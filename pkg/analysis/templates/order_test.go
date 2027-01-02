// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// lateFirst reports each function, the first ones last.
type lateFirst struct{}

func (lateFirst) Name() string { return "late_first" }

func (lateFirst) Analyze(ctx *TemplateContext) []Finding {
	loc := ctx.Engine.LocationOf(ctx.Func.Func.Pos())
	time.Sleep(time.Duration(20-loc.Line) * time.Millisecond)
	return []Finding{{Kind: "late_first", Location: loc}}
}

// TestRunTemplate_Order: findings are in the order of their position, in
// whatever order the functions are done (#67).
func TestRunTemplate_Order(t *testing.T) {
	var src strings.Builder
	src.WriteString("package testpkg\n\n")
	for i := range 8 {
		fmt.Fprintf(&src, "func f%d() {}\n", i)
	}
	var lines []int
	for _, f := range RunTemplate(setupProject(t, src.String()), lateFirst{}) {
		lines = append(lines, f.Location.Line)
	}
	if want := []int{3, 4, 5, 6, 7, 8, 9, 10}; !slices.Equal(lines, want) {
		t.Errorf("findings at lines %v, want %v", lines, want)
	}
}
