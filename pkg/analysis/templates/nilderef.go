// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"

	"github.com/trendvidia/caliper/pkg/analysis/cfg"
	"github.com/trendvidia/caliper/pkg/analysis/patterns"
)

// NilDeref detects potential nil pointer dereferences by checking that
// guard values (error or ok bool) from two-value assignments are checked
// before the potentially-nil value is dereferenced.
//
// It catches:
//   - Using a pointer from (value, error) return without checking error first
//   - Using a value from (value, ok) map/typeassert without checking ok
//   - Dereferencing a pointer that was checked on one path but not another
//
// Passing the guard to a function counts as a check, as the function may not
// return.
type NilDeref struct {
	FuncPattern *patterns.Pattern // optional: restrict analysis to matching functions
}

func (nd *NilDeref) Name() string { return "nil_deref" }

func (nd *NilDeref) Analyze(ctx *TemplateContext) []Finding {
	if ctx.Func.Func.Body == nil {
		return nil
	}

	// If a function pattern is set, skip non-matching functions.
	if nd.FuncPattern != nil {
		if nd.FuncPattern.MatchNode(ctx.Func.Func, ctx.Func.Info) == nil {
			return nil
		}
	}

	var findings []Finding
	for _, block := range ctx.CFG.Blocks {
		if block.Kind == cfg.BlockDefer {
			continue // also in the block where it is deferred
		}
		for i, node := range block.Nodes {
			assign, ok := node.(*ast.AssignStmt)
			if !ok {
				continue
			}
			g := newGuarded(ctx.Func.Info, assign)
			if g == nil {
				continue
			}
			path, use := g.uncheckedUse(block, i)
			if use == nil {
				continue
			}
			what := "use"
			if g.isError {
				what = "dereference"
			}
			findings = append(findings, Finding{
				Kind:     "nil_deref",
				Severity: "error",
				Message: fmt.Sprintf("%s may be nil: %s not checked before %s (line %d)",
					g.v.Name(), g.guard.Name(), what, ctx.Fset.Position(use.Pos()).Line),
				Location:   ctx.Engine.LocationOf(assign.Pos()),
				Suggestion: fmt.Sprintf("Check %s before using %s", g.guard.Name(), g.v.Name()),
				Path:       path,
			})
		}
	}
	return findings
}

// guarded is a variable that may be nil, and the error or bool it came with,
// which says whether it is.
type guarded struct {
	info     *types.Info
	v, guard types.Object
	isError  bool
}

// newGuarded returns the variable of an assignment such as v, err := f() or
// v, ok := m[k], or nil if it is no such assignment. With _ for the guard the
// author chose not to check, which find_error_swallow reports.
func newGuarded(info *types.Info, assign *ast.AssignStmt) *guarded {
	if len(assign.Lhs) != 2 || len(assign.Rhs) != 1 {
		return nil
	}
	val, ok1 := assign.Lhs[0].(*ast.Ident)
	guard, ok2 := assign.Lhs[1].(*ast.Ident)
	results, ok3 := info.TypeOf(assign.Rhs[0]).(*types.Tuple)
	if !ok1 || !ok2 || !ok3 || val.Name == "_" || guard.Name == "_" || results.Len() != 2 {
		return nil
	}
	g := &guarded{info: info, v: info.ObjectOf(val), guard: info.ObjectOf(guard)}
	if g.v == nil || g.guard == nil {
		return nil
	}
	if call, ok := assign.Rhs[0].(*ast.CallExpr); ok {
		// It always returns a value. The bool says whose it is.
		if fn := calledFunc(info, call); fn != nil && fn.FullName() == "(*sync.Map).LoadOrStore" {
			return nil
		}
	}
	switch t := results.At(1).Type(); {
	case isErrorType(t):
		g.isError = true
	case !isBoolType(types.Default(t).Underlying()):
		return nil
	}
	return g
}

// uncheckedUse returns the nearest use of the variable that panics if it is
// nil, on a path from node i of the block on which nothing was checked.
func (g *guarded) uncheckedUse(start *cfg.Block, i int) ([]int, ast.Node) {
	type key struct {
		block *cfg.Block
		// fresh is false once guard has another value. Checking that says
		// nothing about v.
		fresh bool
	}
	type state struct {
		key
		path []int
	}
	visited := map[key]bool{}
	queue := []state{{key{start, true}, []int{start.ID}}}
	nodes := start.Nodes[i+1:]
	for first := true; len(queue) > 0; first = false {
		cur := queue[0]
		queue = queue[1:]
		if !first {
			if visited[cur.key] || cur.block.Kind == cfg.BlockDefer {
				continue
			}
			visited[cur.key] = true
			nodes = cur.block.Nodes
		}
		s := &nilScan{guarded: g, fresh: cur.fresh}
		for _, n := range nodes {
			// What a range or a type switch goes over, or a switch compares.
			if e, ok := n.(ast.Expr); ok && g.is(e, g.v) {
				s.done = true
			}
			s.node(n)
		}
		if s.use != nil {
			return cur.path, s.use
		}
		if s.done {
			continue
		}
		for _, succ := range cur.block.Succs {
			path := append(append([]int{}, cur.path...), succ.ID)
			queue = append(queue, state{key{succ, s.fresh}, path})
		}
	}
	return nil, nil
}

func (g *guarded) is(e ast.Expr, obj types.Object) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	return ok && g.info.ObjectOf(id) == obj
}

// nilScan goes through code in the order it runs, up to the first thing that
// decides about the variable.
type nilScan struct {
	*guarded
	fresh bool
	done  bool     // checked, or v has another value
	use   ast.Node // a use before that
}

func (s *nilScan) node(n ast.Node) {
	ast.Inspect(n, func(n ast.Node) bool {
		if n == nil || s.done {
			return false
		}
		switch n := n.(type) {
		case *ast.AssignStmt:
			s.assign(n)
			return false
		case *ast.ValueSpec:
			if len(n.Names) == 2 && len(n.Values) == 1 && s.asserts(n.Values[0]) {
				s.done = true
			}
		case *ast.FuncLit:
			// It runs later, or not at all. If it looks at the guard, that is
			// taken as the check.
			s.done = s.fresh && mentions(s.info, n, s.guard)
			return false
		case *ast.Ident:
			// Any use of the guard: a condition, or a helper that gets it.
			s.done = s.fresh && s.info.Uses[n] == s.guard
		case *ast.BinaryExpr:
			if (n.Op == token.EQL || n.Op == token.NEQ) &&
				(s.is(n.X, s.v) && s.isNil(n.Y) || s.is(n.Y, s.v) && s.isNil(n.X)) {
				s.done = true
			}
		case *ast.UnaryExpr:
			if n.Op == token.AND && s.is(n.X, s.v) { // it can be set through that
				s.done = true
			}
		case *ast.CallExpr:
			if id, ok := ast.Unparen(n.Fun).(*ast.Ident); ok && len(n.Args) == 1 && s.is(n.Args[0], s.v) &&
				s.info.Uses[id] == types.Universe.Lookup("len") {
				s.done = true
			}
			s.panics(n, n.Fun, isKind[*types.Signature])
		case *ast.SelectorExpr:
			s.panics(n, n.X, isKind[*types.Pointer], isKind[*types.Interface])
		case *ast.StarExpr:
			s.panics(n, n.X, isKind[*types.Pointer])
		case *ast.TypeAssertExpr:
			s.panics(n, n.X, isKind[*types.Interface])
		case *ast.IndexExpr: // reading a nil map is fine
			s.panics(n, n.X, isKind[*types.Slice], isKind[*types.Pointer])
		}
		return !s.done
	})
}

// assign scans an assignment. The right side runs first.
func (s *nilScan) assign(a *ast.AssignStmt) {
	if len(a.Lhs) == 2 && len(a.Rhs) == 1 && s.asserts(a.Rhs[0]) {
		s.done = true
	}
	for i, rhs := range a.Rhs {
		if len(a.Lhs) == len(a.Rhs) && s.is(rhs, s.guard) {
			if id, ok := a.Lhs[i].(*ast.Ident); ok && id.Name == "_" {
				continue // _ = err checks nothing
			}
		}
		if !s.done {
			s.node(rhs)
		}
	}
	for _, lhs := range a.Lhs {
		if s.done {
			return
		}
		if _, ok := lhs.(*ast.Ident); ok {
			continue
		}
		if m, ok := lhs.(*ast.IndexExpr); ok {
			s.panics(m, m.X, isKind[*types.Map])
		}
		if !s.done {
			s.node(lhs)
		}
	}
	for _, lhs := range a.Lhs {
		if s.is(lhs, s.v) {
			s.done = true
		}
		if s.is(lhs, s.guard) {
			s.fresh = false
		}
	}
}

// panics records n as the use if x is the variable and has one of the kinds
// for which n panics if it is nil.
func (s *nilScan) panics(n ast.Node, x ast.Expr, kinds ...func(types.Type) bool) {
	if s.done || !s.is(x, s.v) {
		return
	}
	for _, is := range kinds {
		if is(s.v.Type()) {
			s.use, s.done = n, true
		}
	}
}

// asserts reports whether e is v.(T). With a second result it does not panic,
// and says whether v is nil.
func (s *nilScan) asserts(e ast.Expr) bool {
	t, ok := ast.Unparen(e).(*ast.TypeAssertExpr)
	return ok && s.is(t.X, s.v)
}

func (s *nilScan) isNil(e ast.Expr) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	return ok && s.info.Uses[id] == types.Universe.Lookup("nil")
}

func isKind[T types.Type](t types.Type) bool {
	if _, ok := types.Unalias(t).(*types.TypeParam); ok {
		return false // its underlying type is its constraint
	}
	_, ok := t.Underlying().(T)
	return ok
}

func mentions(info *types.Info, n ast.Node, obj types.Object) bool {
	found := false
	ast.Inspect(n, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && info.Uses[id] == obj {
			found = true
		}
		return !found
	})
	return found
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

func isErrorType(t types.Type) bool {
	iface := types.Universe.Lookup("error").Type().Underlying().(*types.Interface)
	return types.Implements(t, iface) ||
		types.Implements(types.NewPointer(t), iface)
}

func isBoolType(t types.Type) bool {
	b, ok := t.(*types.Basic)
	return ok && b.Kind() == types.Bool
}
