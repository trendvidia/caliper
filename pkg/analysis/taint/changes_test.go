// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package taint

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/trendvidia/caliper/pkg/analysis"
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
		{"struct field", `v := &T{A: r.Host}; q(v.A)`, 1},
		{"field of a variable", `var v T; v.A = r.Host; q(v.A)`, 1},
		{"filled by a library", `var v T; json.NewDecoder(r.Body).Decode(&v); q(v.A)`, 1},
		{"field filled by a library", `var v T; fmt.Sscan(r.Host, &v.A); q(v.A)`, 1},
		{"builder", `var b strings.Builder; b.WriteString(r.Host); q(b.String())`, 1},
		{"printed to a builder", `var b strings.Builder; fmt.Fprintf(&b, "a%s", r.Host); q(b.String())`, 1},
		{"sink behind an interface", `store.Find(r.Host)`, 1},
		{"returned through an interface", `q(store.Echo(r.Host))`, 1},
		{"query text through an interface", `dbtx.Query("select " + r.Host)`, 1},
		{"printed", `fmt.Fprintf(r.W, "a%s", r.Host)`, 1},

		{"other field", `v := &T{A: r.Host}; q(v.B)`, 0},
		{"same field of another struct", `v, w := &T{A: r.Host}, &T{A: "a"}; _ = v.A; q(w.A)`, 0},
		{"other field filled by a library", `var v T; fmt.Sscan(r.Host, &v.A); q(v.B)`, 0},
		{"dropped through an interface", `q(store.Drop(r.Host))`, 0},
		{"interface that a library declares", `r.W.Write([]byte(r.Host))`, 0}, // may be loud, or any other writer
		{"placeholder through an interface", `dbtx.Query("select $1", r.Host)`, 0},
		{"row found by a tainted value", `var s string; dbtx.Query("select $1", r.Host).Scan(&s); q(s)`, 0},
		{"clean text to a tainted builder", `var b strings.Builder; b.WriteString(r.Host); fmt.Fprintf(&b, "a")`, 0},
		{"shared writer", `w := io.Writer(os.Stdout); fmt.Fprint(w, r.Host); q(fmt.Sprint(w))`, 0},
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

import ("context"; "encoding/json"; "fmt"; "io"; "net/url"; "os"; "strconv"; "strings")

// Request and DB stand for those of net/http and database/sql, whose call
// graph takes minutes to build under the race detector.
type Request struct { Host string; URL *url.URL; Body io.Reader; Ctx context.Context; W io.Writer }
type DB struct{}

type Row struct{}

func (*Row) Scan(...any)                                                {}
func (*DB) Query(query string, args ...any) *Row                        { return nil }
func (*DB) QueryContext(ctx context.Context, query string, args ...any) {}

var db *DB

type T struct { A, B string }

type Store interface { Find(s string); Echo(s string) string; Drop(s string) string }
type DBTX interface { Query(query string, args ...any) *Row }
type memory struct{}

type loud struct{}

func (loud) Write(p []byte) (int, error) { q(string(p)); return 0, nil }

func (memory) Find(s string)        { q(s) }
func (memory) Echo(s string) string { return s }
func (memory) Drop(s string) string { return "a" }

var (store Store = memory{}; dbtx DBTX = db; _ = io.Writer(loud{}))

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
			sink("fmt", "Fprintf"),
		},
	}

	var before []TaintFlow
	got := make([]int, len(cases))
	for i := range 3 {
		flows := NewTracker(engine, ipc, config).Analyze()
		if i == 0 {
			before = flows
			for _, flow := range flows {
				if n := flow.Source.Line - first; strings.HasSuffix(flow.Sink.File, "main.go") && n >= 0 {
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

// TestRowOfDependency: what a query of a library returns is not tainted by a
// value for a placeholder, though the result of its other functions is.
func TestRowOfDependency(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"go.mod": "module testpkg\n\ngo 1.23\n",
		"db/db.go": `package db

type Row struct{ v string }

func (r *Row) Scan(to *string) { *to = r.v }

func QueryRow(query string, args ...any) *Row { return &Row{} }
func Quote(s string) string                   { return "'" }
`,
		"app/app.go": `package app

import "testpkg/db"

type Request struct{ Input string }

func query(q string) {}

func row(r *Request)    { var s string; db.QueryRow("select $1", r.Input).Scan(&s); query(s) }
func quoted(r *Request) { query(db.Quote(r.Input)) }
`,
	} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	engine, err := analysis.NewEngine(filepath.Join(dir, "app")) // db is then a dependency
	if err != nil {
		t.Fatal(err)
	}
	ipc, err := engine.InterProcedural()
	if err != nil {
		t.Fatal(err)
	}
	var got []int
	for _, flow := range NewTracker(engine, ipc, TaintConfig{
		Sources: []Source{{Package: "testpkg/app", Type: "Request"}},
		Sinks:   []Sink{{Package: "testpkg/app", Function: "query", ArgIndex: -1}},
	}).Analyze() {
		got = append(got, flow.Sink.Line)
	}
	if want := []int{10}; !slices.Equal(got, want) {
		t.Errorf("flows at lines %v, want %v", got, want)
	}
}
