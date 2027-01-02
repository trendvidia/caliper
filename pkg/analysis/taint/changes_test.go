// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package taint

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestChangedValues: a tainted value is found at the sink also after it was
// changed on the way, unless what is left of it can carry nothing (#79).
func TestChangedValues(t *testing.T) {
	cases := []struct {
		name, body string
		want       int
	}{
		{"as it is", `q(r.Host)`, 1},
		{"concatenated", `q("a" + r.Host)`, 1},
		{"Sprintf", `q(fmt.Sprintf("%s", r.Host))`, 1},
		{"returned", `q(id(r.Host))`, 1},
		{"returned to a second caller", `q(id("a" + r.Host))`, 1},
		{"second result", `_, s := pair(r.Host); q(s)`, 1},
		{"returned through a recursion", `q(rec(r.Host, 3))`, 1},
		{"returned by a generic function", `q(gen(r.Host))`, 1},
		{"converted", `q(string([]byte(r.Host)))`, 1},
		{"variadic sink", `vq("a", r.Host)`, 1},
		{"both arguments", `h := r.Host; q2(h, h)`, 1},
		{"query parameter", `q(r.URL.Query().Get("x"))`, 1},
		{"body", `b, _ := io.ReadAll(r.Body); q(string(b))`, 1},
		{"strings", `q(strings.Join(strings.Split(strings.TrimSpace(r.Host), ","), ";"))`, 1},
		{"append", `q(string(append([]byte("a"), r.Host...)))`, 1},
		{"closure", `h := r.Host; func() { q(h) }()`, 1},
		{"map", `m := map[string]string{"a": r.Host}; q(m["a"])`, 1},
		{"range", `for _, v := range strings.Fields(r.Host) { q(v) }`, 1},
		{"channel", `c := make(chan string, 1); c <- r.Host; q(<-c)`, 1},
		{"type assertion", `var v any = r.Host; q(v.(string))`, 1},
		{"query text", `db.Query("select " + r.Host)`, 1},
		{"query text with context", `db.QueryContext(r.Ctx, "select "+r.Host, 1)`, 1},

		{"other result", `s, _ := pair(r.Host); q(s)`, 0},
		{"dropped by the function", `q(drop(r.Host))`, 0},
		{"dropped by a generic function", `q(gendrop(r.Host))`, 0},
		{"number", `n, _ := strconv.Atoi(r.Host); q(strconv.Itoa(n))`, 0},
		{"length", `q(fmt.Sprint(len(r.Host)))`, 0},
		{"comparison", `if r.Host == "a" { q("b") }; q(fmt.Sprint(r.Host == "a"))`, 0},
		{"hash", `q(fmt.Sprintf("%x", sum(r.Host)))`, 0},
		{"context", `q(fmt.Sprint(context.WithoutCancel(r.Ctx)))`, 0},
		{"map key", `m := map[string]string{}; q(m[r.Host])`, 0},
		{"clean value over a tainted one", `s := []string{r.Host}; c := "a"; s[0] = c; q(c)`, 0},
		{"placeholder", `db.Query("select $1", r.Host)`, 0},
		{"placeholder with context", `db.QueryContext(r.Ctx, "select $1", r.Host)`, 0},
	}
	var src strings.Builder
	src.WriteString(`package testpkg

import ("context"; "fmt"; "io"; "net/url"; "strconv"; "strings")

// Request and DB stand for those of net/http and database/sql, whose call
// graph takes minutes to build under the race detector.
type Request struct { Host string; URL *url.URL; Body io.Reader; Ctx context.Context }
type DB struct{}

func (*DB) Query(query string, args ...any)                             {}
func (*DB) QueryContext(ctx context.Context, query string, args ...any) {}

var db *DB

func q(s string)                       {}
func q2(a, b string)                   {}
func vq(s ...string)                   {}
func id(s string) string               { return s }
func gen[T any](v T) T                 { return v }
func gendrop[T any](v T) string        { return "a" }
func drop(s string) string             { return "a" }
func pair(s string) (string, string)   { return "a", s }
func sum(s string) (h [4]byte)         { copy(h[:], s); return [4]byte{s[0]} }
func rec(s string, n int) string       { if n > 0 { return rec(s, n-1) }; return s }
`)
	first := strings.Count(src.String(), "\n") + 1
	for i, c := range cases {
		fmt.Fprintf(&src, "func h%d(r *Request) { %s }\n", i, c.body)
	}
	engine, ipc := setupTaintProject(t, map[string]string{"main.go": src.String()})
	sink := func(pkg, name string) Sink { return Sink{Package: pkg, Function: name, ArgIndex: -1} }
	config := TaintConfig{
		Sources: []Source{{Package: "testpkg", Type: "Request"}},
		Sinks: []Sink{
			sink("testpkg", "q"), sink("testpkg", "q2"), sink("testpkg", "vq"),
			sink("testpkg", "Query"), sink("testpkg", "QueryContext"),
		},
	}

	var before []TaintFlow
	got := make([]int, len(cases))
	for i := range 3 {
		flows := NewTracker(engine, ipc, config).Analyze()
		if i == 0 {
			before = flows
			for _, flow := range flows {
				if n := flow.Sink.Line - first; strings.HasSuffix(flow.Sink.File, "main.go") && n >= 0 && flow.Source.Line == flow.Sink.Line {
					got[n]++
				} else {
					t.Errorf("a flow that no case has: %v to %v", flow.Source, flow.Sink)
				}
			}
		} else if !slices.EqualFunc(flows, before, func(a, b TaintFlow) bool { return slices.Equal(a.Path, b.Path) }) {
			t.Error("another answer for the same code")
		}
	}
	// net/url writes its own URLs to a strings.Builder, and this code has none
	config = TaintConfig{
		Sources: []Source{{Package: "net/url", Type: "URL"}},
		Sinks:   []Sink{sink("strings", "WriteString")},
	}
	if flows := NewTracker(engine, ipc, config).Analyze(); len(flows) > 0 {
		t.Errorf("%d flows that start in a dependency, such as %v", len(flows), flows[0])
	}
	for i, c := range cases {
		if got[i] != c.want {
			t.Errorf("%s: %d flows, want %d: %s", c.name, got[i], c.want, c.body)
		}
	}
}

// TestPathOfChange: the path names each step, those in the function called
// included.
func TestPathOfChange(t *testing.T) {
	engine, ipc := setupTaintProject(t, map[string]string{"main.go": `package testpkg

type Request struct{ Input string }

func query(q string) {}

func id(s string) string {
	return s
}

func handler(r *Request) {
	query("a" + id(r.Input))
}
`})
	flows := NewTracker(engine, ipc, TaintConfig{
		Sources: []Source{{Package: "testpkg", Type: "Request"}},
		Sinks:   []Sink{{Package: "testpkg", Function: "query", ArgIndex: -1}},
	}).Analyze()
	if len(flows) != 1 {
		t.Fatalf("%d flows, want 1", len(flows))
	}
	var got []string
	for _, step := range flows[0].Path {
		got = append(got, fmt.Sprintf("%s:%d", step.Kind, step.Location.Line))
	}
	want := []string{"parameter:11", "field:12", "unop:12", "call_arg:12", "parameter:7", "return:8", "assign:12", "call_arg:12"}
	if !slices.Equal(got, want) {
		t.Errorf("path %v, want %v", got, want)
	}
}
