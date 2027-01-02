// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"strings"
	"testing"
)

// TestRace_VariableOfAnotherFunction: what the race checks say of a captured
// variable comes from that variable, not from one of the same name elsewhere
// in the package (#59). The lookup went by name over a map, so a wrong answer
// came and went; the many namesakes make it come.
func TestRace_VariableOfAnotherFunction(t *testing.T) {
	var src strings.Builder
	src.WriteString(`package testpkg

type T struct{ n int }

func counter() int { v := 0; go func() { v = 1 }(); return v }
func value() T { w := T{}; go func() { w.n = 1 }(); return w }
func grows() int { s := []int{}; for range 3 { go func() { s = append(s, 1) }() }; return 0 }
func blank() { _, a := 1, 2; go func() { _ = a }(); _ = a }
func ownLoopVar() int { v := 0; go func() { for v := range 3 { _ = v } }(); v = 2; return v }
func field(w *T) int { n := 0; go func() { w.n = 1 }(); n = 2; return n }
`)
	for _, c := range "abcdefghijklmnopqrst" {
		src.WriteString("func other" + string(c) + "(v chan int, w *T, s int) { _, _, _ = v, w, s }\n")
	}
	engine := setupProject(t, src.String())
	got := make(map[string][]Finding)
	for _, fc := range engine.FuncNodes() {
		ctx := BuildContext(engine, fc)
		name := fc.Func.Name.Name
		got[name] = append((&RaceCondition{}).Analyze(ctx), (&SliceAppendRace{}).Analyze(ctx)...)
	}
	if len(got["counter"]) != 1 {
		t.Errorf("counter: %d findings, want 1: a channel v in another function hides it", len(got["counter"]))
	}
	if f := got["value"]; len(f) != 1 || !strings.Contains(f[0].Message, "(type: testpkg.T)") {
		t.Errorf("value: want one finding of type testpkg.T, got %v", f)
	}
	if len(got["grows"]) == 0 {
		t.Error("grows: no finding: an int s in another function hides it")
	}
	for _, name := range []string{"blank", "field", "ownLoopVar"} {
		if f := got[name]; len(f) != 0 {
			t.Errorf("%s: want no finding, got %v", name, f)
		}
	}
}
