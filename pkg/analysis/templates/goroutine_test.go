// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"fmt"
	"strings"
	"testing"
)

// TestGoroutineLeak_LoopExits runs the check on goroutines that differ only
// in how their endless loop ends, or doesn't (#54).
func TestGoroutineLeak_LoopExits(t *testing.T) {
	const decls = `package testpkg

import (
	"context"
	"log"
	"os"
	"runtime"
	"time"
)

var (
	_ context.Context
	_ = log.Fatal
	_ = os.Exit
	_ = runtime.Goexit
	_ = time.Now
)

func work() bool { return false }

`
	cases := []struct {
		name, body string
		leak       bool
	}{
		// the loop ends
		{"return", `for { if work() { return } }`, false},
		{"break", `for { if work() { break } }`, false},
		{"labeled break from a switch", `loop: for { switch { case work(): break loop } }`, false},
		{"labeled break from a select", `loop: for { select { case <-done: break loop; case <-ch: } }`, false},
		{"return from a select", `for { select { case <-ctx.Done(): return; case <-ch: work() } }`, false},
		{"return on a closed channel", `for { if _, ok := <-ch; !ok { return } }`, false},
		{"return from an inner loop", `for { for range xs { return } }`, false},
		{"goto out", `for { if work() { goto end } }
end:
	work()`, false},
		{"continue of an outer loop", `outer: for range xs { for { if work() { continue outer } } }`, false},
		{"break of an outer loop", `outer: for range xs { for { if work() { break outer } } }`, false},
		{"panic", `for { if work() { panic("x") } }`, false},
		{"os.Exit", `for { if work() { os.Exit(1) } }`, false},
		{"runtime.Goexit", `for { if work() { runtime.Goexit() } }`, false},
		{"log.Fatal", `for { if work() { log.Fatal("x") } }`, false},
		{"condition", `for !work() { }`, false},
		{"range over a channel", `for range ch { work() }`, false},
		{"endless loop in a literal nothing calls", `f := func() { for { work() } }; _ = f`, false},
		{"return of the literal the loop is in", `func() { for { if work() { return } } }()`, false},

		// the loop never ends
		{"no exit", `for { work() }`, true},
		{"for true", `for true { work() }`, true},
		{"post statement, no condition", `for i := 0; ; i++ { work() }`, true},
		{"break of a switch", `for { switch { case work(): break } }`, true},
		{"break of a select", `for { select { case <-done: break; case <-ch: work() } }`, true},
		{"break of an inner loop", `for { for { if work() { break } } }`, true},
		{"return of a nested closure", `for { f := func() { return }; f() }`, true},
		{"return of a deferred closure", `for { defer func() { return }() }`, true},
		{"deferred panic, which waits for a return", `for { defer panic("x") }`, true},
		{"goto inside", `for { if work() { goto next }; work(); next: work() }`, true},
		{"continue", `loop: for { if work() { continue loop }; work() }`, true},
		{"local function named panic", `panic := func(string) {}; for { panic("x") }`, true},
		{"loop in a literal called in place", `func() { for { work() } }()`, true},
		{"second loop never ends", `for { if work() { break } }; for { work() }`, true},
		{"receive", `t := time.NewTicker(1); for { <-t.C; work() }`, true},
		{"range over an int", `for { for range 3 { work() } }`, true},
		{"range over a slice", `for { for i := range xs { _ = i } }`, true},
	}

	// one package for all the cases, a function each: loading is what costs
	var src strings.Builder
	src.WriteString(decls)
	for i, c := range cases {
		fmt.Fprintf(&src, "\nfunc case%d(ctx context.Context, ch chan int, done chan struct{}, xs []int) {\n\tgo func() {\n%s\n\t}()\n}\n", i, c.body)
	}
	engine := setupProject(t, src.String())
	found := make(map[string]int)
	analyzed := make(map[string]bool)
	for _, fc := range engine.FuncNodes() {
		name := fc.Func.Name.Name
		analyzed[name] = true
		found[name] = len((&GoroutineLeak{}).Analyze(BuildContext(engine, fc)))
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			name := fmt.Sprintf("case%d", i)
			if !analyzed[name] {
				t.Fatal("the case was not analyzed")
			}
			want := 0
			if c.leak {
				want = 1
			}
			if got := found[name]; got != want {
				t.Errorf("%d findings, want %d", got, want)
			}
		})
	}
}
