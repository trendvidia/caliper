// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"fmt"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/trendvidia/caliper/pkg/analysis"
)

// unlockedFieldPrelude is the struct each case of TestUnlockedField is about,
// with n written under the mutex.
const unlockedFieldPrelude = `package testpkg

import (
	"sort"
	"sync"
)

var _ = sort.Slice

type S struct {
	mu sync.Mutex
	n  int
	m  map[string]int
	xs []int
}

func (s *S) Set(n int) { s.mu.Lock(); defer s.mu.Unlock(); s.n = n; s.xs = nil }
func (s *S) Put(k string) { s.mu.Lock(); defer s.mu.Unlock(); s.m[k] = 1 }
`

func TestUnlockedField(t *testing.T) {
	cases := []struct {
		name, src string
		want      string // the field reported, or ""
	}{
		// the three shapes of #52 that a lock in another method guards
		{"read in another method", `func (s *S) Get() int { return s.n }`, "S.n"},
		{"map read", `func (s *S) Has(k string) bool { return s.m[k] > 0 }`, "S.m"},
		{"read after the unlock", `func (s *S) Late() int { s.mu.Lock(); s.mu.Unlock(); return s.n }`, "S.n"},
		{"locked on one path only", `func (s *S) Some(b bool) int { if b { s.mu.Lock(); defer s.mu.Unlock() }; return s.n }`, "S.n"},
		{"another value's lock", `func (s *S) Other(o *S) int { o.mu.Lock(); defer o.mu.Unlock(); return s.n }`, "S.n"},
		{"read in a goroutine", `func (s *S) Go() { s.mu.Lock(); defer s.mu.Unlock(); go func() { println(s.n) }() }`, "S.n"},
		{"helper called both ways", `
func (s *S) sum() int { return s.n }
func (s *S) A() int { s.mu.Lock(); defer s.mu.Unlock(); return s.sum() }
func (s *S) B() int { return s.n + s.sum() }`, "S.n"},

		{"locked read", `func (s *S) Get() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }`, ""},
		{"locked, unlocked early on a branch", `func (s *S) Get(b bool) int { s.mu.Lock(); if b { s.mu.Unlock(); return 0 }; n := s.n; s.mu.Unlock(); return n }`, ""},
		{"TryLock", `func (s *S) Get() int { if !s.mu.TryLock() { return 0 }; defer s.mu.Unlock(); return s.n }`, ""},
		{"unexported reader", `func (s *S) get() int { return s.n }`, ""},
		{"written without the lock too", `func (s *S) Get() int { return s.n }
func (s *S) reset() { s.n = 0 }`, ""},
		{"constructor", `func NewS() *S { s := &S{}; s.n = 1; println(s.n); return s }`, ""},
		{"constructor that only reads", `func NewS() *S { s := &S{}; println(s.n); return s }`, ""},
		{"constructor's write is no excuse", `func NewS() *S { s := &S{}; s.n = 1; return s }
func (s *S) Get() int { return s.n }`, "S.n"},
		{"caller holds it", `
func (s *S) Sum() int { return s.n }
func (s *S) A() int { s.mu.Lock(); defer s.mu.Unlock(); return s.Sum() }`, ""},
		{"caller's caller holds it", `
func (s *S) Sum() int { return s.n }
func (s *S) mid() int { return s.Sum() }
func (s *S) A() int { s.mu.Lock(); defer s.mu.Unlock(); return s.mid() }`, ""},
		{"named Locked", `func (s *S) SumLocked() int { return s.n }`, ""},
		{"lock taken by a helper", `
func (s *S) lock() { s.mu.Lock() }
func (s *S) Get() int { s.lock(); defer s.mu.Unlock(); return s.n }`, ""},
		{"literal called under the lock", `func (s *S) Sort() { s.mu.Lock(); defer s.mu.Unlock(); sort.Slice(s.xs, func(i, j int) bool { return s.xs[i] < s.xs[j] }) }`, ""},
		{"local function under the lock", `func (s *S) Twice() int { s.mu.Lock(); defer s.mu.Unlock(); get := func() int { return s.n }; return get() + get() }`, ""},
		{"recursive local function", `func (s *S) Deep() { s.mu.Lock(); defer s.mu.Unlock(); var f func(int); f = func(i int) { if i > s.n { f(i - 1) } }; f(9) }`, ""},
		{"local function returned", `func (s *S) Later() func() int { s.mu.Lock(); defer s.mu.Unlock(); get := func() int { return s.n }; get(); return get }`, "S.n"},
		{"local function in a goroutine", `func (s *S) Apart() { s.mu.Lock(); defer s.mu.Unlock(); get := func() { println(s.n) }; get(); go get() }`, "S.n"},
		{"function kept outside", `var hook func() int
func (s *S) Keep() { s.mu.Lock(); defer s.mu.Unlock(); hook = func() int { return s.n } }`, "S.n"},
		{"address", `func (s *S) Addr() *int { return &s.n }`, ""},

		{"method value may run unlocked", `
func (s *S) Sum() int { return s.n }
func (s *S) A() func() int { s.mu.Lock(); defer s.mu.Unlock(); s.Sum(); return s.Sum }`, "S.n"},
		{"helper releases the lock", `
func (s *S) unlock() { s.mu.Unlock() }
func (s *S) Get() int { s.mu.Lock(); s.unlock(); return s.n }`, "S.n"},
		{"variable assigned under the lock", `func Walk(s, o *S) int { s.mu.Lock(); s = o; return s.n }`, "S.n"},
		{"embedded mutex", `
type E struct{ sync.RWMutex; v int }
func (e *E) Set() { e.Lock(); e.v++; e.Unlock() }
func (e *E) Good() int { e.RLock(); defer e.RUnlock(); return e.v }
func (e *E) Bad() int { return e.v }`, "E.v"},
		{"lock of a Cond", `
type C struct{ cond *sync.Cond; v int }
func (c *C) Set() { c.cond.L.Lock(); c.v++; c.cond.L.Unlock(); c.cond.Broadcast() }
func (c *C) Good() int { c.cond.L.Lock(); defer c.cond.L.Unlock(); for c.v == 0 { c.cond.Wait() }; return c.v }
func (c *C) Bad() int { return c.v }`, "C.v"},
		{"lock of a Cond, all locked", `
type C struct{ cond sync.Cond; v int }
func (c *C) Set() { c.cond.L.Lock(); c.v++; c.cond.L.Unlock() }
func (c *C) Get() int { c.cond.L.Lock(); defer c.cond.L.Unlock(); return c.v }`, ""},
		{"embedded Cond", `
type C struct{ *sync.Cond; v int }
func (c *C) Set() { c.L.Lock(); c.v++; c.L.Unlock() }
func (c *C) Good() int { c.Cond.L.Lock(); defer c.Cond.L.Unlock(); return c.v }
func (c *C) Bad() int { return c.v }`, "C.v"},
		{"Cond made under the lock", `
type C struct{ mu sync.Mutex; cond *sync.Cond }
func (c *C) Init() { c.mu.Lock(); c.cond = sync.NewCond(&c.mu); c.mu.Unlock() }
func (c *C) Wake() { c.cond.Broadcast() }`, ""},
		{"Cond of the mutex", `
type C struct{ mu sync.Mutex; cond *sync.Cond; v int }
func NewC() *C { c := &C{}; c.cond = sync.NewCond(&c.mu); return c }
func (c *C) Set() { c.cond.L.Lock(); c.v++; c.cond.L.Unlock() }
func (c *C) Get() int { c.mu.Lock(); defer c.mu.Unlock(); return c.v }`, ""},
	}

	// one module for all the cases, a package each: loading is what costs
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module testpkg\n\ngo 1.23\n")
	for i, c := range cases {
		write(fmt.Sprintf("case%d/code.go", i), unlockedFieldPrelude+c.src)
	}
	engine, err := analysis.NewEngine(dir, "./...")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(engine.Packages()); got != len(cases) {
		t.Fatalf("%d packages loaded, want %d", got, len(cases))
	}
	found := make(map[string][]Finding)
	for _, f := range RunTemplate(engine, &UnlockedField{}) {
		pkg := filepath.Base(filepath.Dir(f.Location.File))
		found[pkg] = append(found[pkg], f)
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := found[fmt.Sprintf("case%d", i)]
			if c.want == "" {
				if len(got) != 0 {
					t.Errorf("want nothing, got %q", got[0].Message)
				}
				return
			}
			if len(got) != 1 || !strings.HasPrefix(got[0].Message, c.want+" is read without the lock") {
				t.Errorf("want %s once, got %q", c.want, messages(got))
			}
		})
	}
}

// TestUnlockedField_OncePerField: many unlocked reads are one finding, at
// the first, that says how many more there are.
func TestUnlockedField_OncePerField(t *testing.T) {
	engine := setupProject(t, unlockedFieldPrelude+`
func (s *S) A() int { return s.n + s.n }
func (s *S) B() int { return s.n }
`)
	got := RunTemplate(engine, &UnlockedField{})
	if len(got) != 1 || !strings.Contains(got[0].Message, "in A (and 2 more)") {
		t.Errorf("want one finding in A with 2 more, got %q", messages(got))
	}
}

// TestUnlockedField_FileOrder: which file was parsed first does not change what
// a finding names.
func TestUnlockedField_FileOrder(t *testing.T) {
	pos := func(fset *token.FileSet, name string) token.Pos { return fset.AddFile(name, -1, 10).Pos(0) }
	dir := t.TempDir()
	for name, text := range map[string]string{"go.mod": "module testpkg\n\ngo 1.23\n", "a.go": "package testpkg\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	engine, err := analysis.NewEngine(dir, "./...")
	if err != nil {
		t.Fatal(err)
	}
	u := &fieldUses{engine: engine}
	z, b := pos(engine.Fset(), "z.go"), pos(engine.Fset(), "b.go") // z.go was parsed first
	if !u.before(b, z) || u.before(z, b) || !u.before(z, z+1) || u.before(z+1, z) {
		t.Error("not ordered by file name, then position")
	}
}

// TestUnlockedField_OptIn: the rule can be asked for by name, and runs only
// then (#52).
func TestUnlockedField_OptIn(t *testing.T) {
	if _, ok := ByKind("unlocked_field").(*UnlockedField); !ok {
		t.Error("ByKind does not know unlocked_field")
	}
	if slices.Contains(DefaultKinds, "unlocked_field") {
		t.Error("unlocked_field is a default rule; it is meant to be opt-in")
	}
}
