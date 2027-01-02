// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"fmt"
	"go/ast"
	"strings"
	"sync/atomic"

	"github.com/trendvidia/caliper/pkg/analysis/cfg"
	"github.com/trendvidia/caliper/pkg/analysis/patterns"
)

// ResourceLeak detects resources that are acquired and still held at a return
// or the end of the function, on any path: not released, and not returned,
// stored or passed to code that can release them. A path on which the
// acquisition failed holds nothing.
type ResourceLeak struct {
	AcquirePattern *patterns.Pattern
	ReleaseMethod  string // e.g., "Close", "Unlock"
	// Severity has no effect: a path without release is reported with either
	// value. AnyPath used to report the paths that do release.
	Severity cfg.Quantifier

	bodies bodies
	// what Analyze saw, for Err
	matched, releasable atomic.Int64
}

func NewResourceLeak(acquirePattern string, releaseMethod string, allPaths bool) (*ResourceLeak, error) {
	p, err := patterns.Compile(acquirePattern)
	if err != nil {
		return nil, fmt.Errorf("compiling acquire pattern: %w", err)
	}
	if releaseMethod == "" {
		releaseMethod = "Close"
	}
	q := cfg.AllPaths
	if !allPaths {
		q = cfg.AnyPath
	}
	return &ResourceLeak{
		AcquirePattern: p,
		ReleaseMethod:  releaseMethod,
		Severity:       q,
	}, nil
}

// Err returns an error if the acquisitions found so far return nothing that has
// the release method. No finding does not mean that there is no leak then.
func (rl *ResourceLeak) Err() error {
	if rl.matched.Load() > 0 && rl.releasable.Load() == 0 {
		return fmt.Errorf("nothing that %s returns has a method %s", rl.AcquirePattern, rl.ReleaseMethod)
	}
	return nil
}

func (rl *ResourceLeak) Name() string { return "resource_leak" }

func (rl *ResourceLeak) Analyze(ctx *TemplateContext) []Finding {
	var findings []Finding

	// Step 1: Find all blocks where the acquire pattern matches.
	for _, block := range ctx.CFG.Blocks {
		for _, node := range block.Nodes {
			bindings := rl.AcquirePattern.MatchNode(node, ctx.Func.Info)
			if bindings == nil {
				continue
			}

			// Step 2: Determine the variable that holds the resource.
			r := rl.resourceOf(ctx, node)
			if r == nil {
				continue
			}
			resourceVar := r.v.Name()
			if r.field != "" {
				resourceVar += "." + r.field
			}

			// Step 3: Find the paths that end with the resource still held.
			violations := r.unreleased(ctx.CFG, block, node)

			if len(violations) > 0 {
				findings = append(findings, Finding{
					Kind:     "resource_leak",
					Severity: "warning",
					Message: fmt.Sprintf(
						"%s acquired but %s.%s() not called on %d path(s)",
						rl.AcquirePattern.String(),
						resourceVar, rl.ReleaseMethod, len(violations),
					),
					Location:    ctx.Engine.LocationOf(node.Pos()),
					Explanation: formatPathExplanation(violations),
					Suggestion:  fmt.Sprintf("Add 'defer %s.%s()' after error check", resourceVar, rl.ReleaseMethod),
					Path:        violations[0].Path,
				})
			}
		}
	}

	return findings
}

// resourceOf returns what "f, err := os.Open(path)" acquires: f, with err to
// tell if there is one. It returns nil if that is not a variable of the
// function, as in "s.f, err = os.Open(path)", which keeps the resource for
// longer than the function runs.
func (rl *ResourceLeak) resourceOf(ctx *TemplateContext, node ast.Node) *resource {
	assign, ok := node.(*ast.AssignStmt)
	if !ok {
		return nil
	}
	info := ctx.Func.Info
	id, ok := assign.Lhs[0].(*ast.Ident)
	if !ok || id.Name == "_" {
		return nil
	}
	v := info.ObjectOf(id)
	if v == nil || v.Pkg() == nil || v.Parent() == v.Pkg().Scope() {
		return nil
	}
	rl.matched.Add(1)
	field, ok := releasedBy(v.Type(), rl.ReleaseMethod)
	if !ok {
		return nil // the pattern also matches calls that return something else
	}
	rl.releasable.Add(1)
	r := &resource{field: field, engine: ctx.Engine, bodies: &rl.bodies, info: info, v: v, release: rl.ReleaseMethod}
	for _, l := range assign.Lhs[1:] {
		if id, ok := l.(*ast.Ident); ok && id.Name != "_" {
			if obj := info.ObjectOf(id); obj != nil && (isErrorType(obj.Type()) || isBoolType(obj.Type().Underlying())) {
				r.guard = obj
			}
		}
	}
	if results := ctx.Func.Func.Type.Results; results != nil {
		for _, field := range results.List {
			for _, name := range field.Names {
				r.result = r.result || info.Defs[name] == v
			}
		}
	}
	return r
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

func formatPathExplanation(violations []cfg.PathResult) string {
	var parts []string
	for i, v := range violations {
		if i >= 3 {
			parts = append(parts, fmt.Sprintf("... and %d more paths", len(violations)-3))
			break
		}
		parts = append(parts, fmt.Sprintf("Path %d: blocks %v → exits without release", i+1, v.Path))
	}
	return strings.Join(parts, "\n")
}
