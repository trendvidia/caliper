// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"go/ast"
	"go/token"
	"go/types"
	"sync"

	"github.com/trendvidia/caliper/pkg/analysis"
	"github.com/trendvidia/caliper/pkg/analysis/cfg"
)

// param is a parameter of a function that a resource was passed to.
type param struct {
	fn *types.Func
	i  int
}

// bodies finds the declaration of a function in the loaded code.
type bodies struct {
	once  sync.Once
	funcs map[*types.Func]*analysis.FuncContext
}

func (b *bodies) of(engine *analysis.Engine, fn *types.Func) *analysis.FuncContext {
	b.once.Do(func() {
		b.funcs = make(map[*types.Func]*analysis.FuncContext)
		for _, fc := range engine.FuncNodes() {
			if f, ok := fc.Info.Defs[fc.Func.Name].(*types.Func); ok {
				b.funcs[f] = fc
			}
		}
	})
	return b.funcs[fn.Origin()]
}

// resource is a variable that a function has to release.
type resource struct {
	engine  *analysis.Engine
	bodies  *bodies
	info    *types.Info
	v       types.Object
	release string // the method that releases it
	// field is the field of v that has the method, as Body of a
	// *http.Response, or "" if v itself has it.
	field string
	// guard is the error, or the bool, that came with the resource. It says
	// whether there is one.
	guard types.Object
	// result is set if v is a named result, which a bare return returns.
	result bool
}

// unreleased returns the paths from the acquisition to an exit on which the
// function holds the resource and does not release it or hand it over.
func (r *resource) unreleased(g *cfg.Graph, start *cfg.Block, acquire ast.Node) []cfg.PathResult {
	type key struct {
		block *cfg.Block
		// fresh is false once guard has another value, such as the error of
		// a later call.
		fresh bool
	}
	type state struct {
		key
		path []int
	}
	clauses := caseConditions(g.Func.Body)
	visited := map[key]bool{}
	queue := []state{{key{start, r.guard != nil}, []int{start.ID}}}
	var leaks []cfg.PathResult
	for first := true; len(queue) > 0; first = false {
		cur := queue[0]
		queue = queue[1:]
		if visited[cur.key] {
			continue
		}
		visited[cur.key] = true

		// A defer block runs a call that was counted where it is deferred, if
		// it was deferred on this path at all.
		switch cur.block.Kind {
		case cfg.BlockExit, cfg.BlockReturn, cfg.BlockDefer:
			leaks = append(leaks, cfg.PathResult{Path: cur.path, RelevantBlock: cur.block})
			continue
		}

		nodes := cur.block.Nodes
		if first {
			for len(nodes) > 0 && nodes[0] != acquire {
				nodes = nodes[1:]
			}
			nodes = nodes[1:]
		}
		done := false
		if conds := clauses[firstStmt(cur.block)]; conds != nil {
			done = true // unless one of the conditions leaves it open
			for _, c := range conds {
				done = done && r.absentIf(c, true, cur.fresh)
			}
		}
		for _, n := range nodes {
			if done = done || r.gone(n, map[param]bool{}); done {
				break
			}
			if r.assignsGuard(n) {
				cur.fresh = false
			}
		}
		if done {
			continue
		}
		for i, succ := range cur.block.Succs {
			if r.absentOn(cur.block, i, cur.fresh) {
				continue
			}
			path := append(append([]int{}, cur.path...), succ.ID)
			queue = append(queue, state{key{succ, cur.fresh}, path})
		}
	}
	return leaks
}

func firstStmt(b *cfg.Block) ast.Stmt {
	if len(b.Stmts) == 0 {
		return nil
	}
	return b.Stmts[0]
}

// caseConditions returns the conditions of each case of a switch without a
// tag, by the first statement of the case. The graph does not hold them.
func caseConditions(body *ast.BlockStmt) map[ast.Stmt][]ast.Expr {
	conds := map[ast.Stmt][]ast.Expr{}
	ast.Inspect(body, func(n ast.Node) bool {
		if s, ok := n.(*ast.SwitchStmt); ok && s.Tag == nil {
			for _, c := range s.Body.List {
				if c := c.(*ast.CaseClause); len(c.List) > 0 && len(c.Body) > 0 {
					conds[c.Body[0]] = c.List
				}
			}
		}
		return true
	})
	return conds
}

// absentOn reports whether there is no resource on the edge to successor i,
// because of the condition at the end of the block.
func (r *resource) absentOn(b *cfg.Block, i int, fresh bool) bool {
	if b.Kind != cfg.BlockBranch || len(b.Nodes) != 1 || len(b.Succs) != 2 {
		return false
	}
	cond, ok := b.Nodes[0].(ast.Expr)
	if !ok {
		return false
	}
	t := r.info.TypeOf(cond)
	if t == nil {
		return false
	}
	if b, ok := t.Underlying().(*types.Basic); !ok || b.Info()&types.IsBoolean == 0 {
		return false // what a range goes over, or a switch
	}
	return r.absentIf(cond, i == 0, fresh)
}

// absentIf reports whether there is no resource if cond has the value.
func (r *resource) absentIf(cond ast.Expr, value, fresh bool) bool {
	isGuard := func(e ast.Expr) bool { return fresh && r.is(e, r.guard) }
	switch c := ast.Unparen(cond).(type) {
	case *ast.Ident: // ok
		return !value && isGuard(c)
	case *ast.UnaryExpr:
		return c.Op == token.NOT && r.absentIf(c.X, !value, fresh)
	case *ast.CallExpr: // errors.Is(err, fs.ErrNotExist)
		if value {
			for _, arg := range c.Args {
				if isGuard(arg) {
					return true
				}
			}
		}
	case *ast.BinaryExpr:
		switch c.Op {
		case token.LAND, token.LOR:
			x, y := r.absentIf(c.X, value, fresh), r.absentIf(c.Y, value, fresh)
			if (c.Op == token.LAND) == value { // both have the value
				return x || y
			}
			return x && y
		case token.EQL, token.NEQ:
			x, y := c.X, c.Y
			if r.isNil(x) {
				x, y = y, x
			}
			equal := (c.Op == token.EQL) == value
			if r.isNil(y) {
				return isGuard(x) && !equal || r.is(x, r.v) && equal
			}
			return equal && (isGuard(x) || isGuard(y)) // err == io.EOF
		}
	}
	return false
}

func (r *resource) is(e ast.Expr, obj types.Object) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	return ok && obj != nil && r.info.ObjectOf(id) == obj
}

func (r *resource) isNil(e ast.Expr) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	return ok && r.info.Uses[id] == types.Universe.Lookup("nil")
}

func (r *resource) assignsGuard(n ast.Node) bool {
	a, ok := n.(*ast.AssignStmt)
	if !ok {
		return false
	}
	for _, l := range a.Lhs {
		if r.is(l, r.guard) {
			return true
		}
	}
	return false
}

// gone reports whether the resource is released in n, or handed over to other
// code that can release it: returned, stored, sent, or passed to a function.
// What a function literal does with it counts as done where the literal is.
func (r *resource) gone(n ast.Node, seen map[param]bool) bool {
	if ret, ok := n.(*ast.ReturnStmt); ok && r.result && len(ret.Results) == 0 {
		return true
	}
	found := false
	var stack []ast.Node
	ast.Inspect(n, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if found {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && r.info.Uses[id] == r.v {
			found = r.goneAt(id, stack, seen)
		}
		stack = append(stack, n)
		return true
	})
	return found
}

// goneAt is gone for one use of the variable, with the nodes around it.
func (r *resource) goneAt(use ast.Expr, parents []ast.Node, seen map[param]bool) bool {
	for i := len(parents) - 1; i >= 0; i-- {
		switch p := parents[i].(type) {
		case *ast.ParenExpr, *ast.TypeAssertExpr:
			use = p.(ast.Expr)
			continue
		case *ast.UnaryExpr:
			if p.Op != token.AND {
				return false
			}
			use = p
			continue
		case *ast.SelectorExpr: // also a method value, as in t.Cleanup(f.Close)
			if r.field != "" && p.Sel.Name == r.field {
				use = p
				continue
			}
			return p.Sel.Name == r.release
		case *ast.ReturnStmt, *ast.CompositeLit, *ast.KeyValueExpr, *ast.ValueSpec:
			return true
		case *ast.SendStmt:
			return p.Value == use
		case *ast.AssignStmt:
			for j, rhs := range p.Rhs {
				if rhs == use && len(p.Lhs) == len(p.Rhs) {
					id, ok := p.Lhs[j].(*ast.Ident)
					return !ok || id.Name != "_"
				}
			}
			return false
		case *ast.CallExpr:
			if r.info.Types[p.Fun].IsType() { // a conversion
				use = p
				continue
			}
			return p.Fun != use && r.takes(p, use, seen)
		default:
			return false
		}
	}
	return false
}

// takes reports whether the called function can release its argument: its body
// does or hands it on, or if the body is not loaded, the type of the parameter
// has the method. An io.Reader does not, so io.ReadAll leaves it to the caller.
func (r *resource) takes(call *ast.CallExpr, arg ast.Expr, seen map[param]bool) bool {
	sig, ok := types.Unalias(r.info.TypeOf(call.Fun)).Underlying().(*types.Signature)
	if !ok {
		return false
	}
	if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
		if b, ok := r.info.Uses[id].(*types.Builtin); ok {
			return b.Name() == "append"
		}
	}
	i := 0
	for i < len(call.Args) && call.Args[i] != arg {
		i++
	}
	variadic := sig.Variadic() && i >= sig.Params().Len()-1
	if variadic {
		i = sig.Params().Len() - 1
	}
	if i >= sig.Params().Len() {
		return false
	}
	if fn := calledFunc(r.info, call); fn != nil && !variadic {
		if fc := r.bodies.of(r.engine, fn); fc != nil && fc.Func.Body != nil {
			p := param{fn.Origin(), i}
			if seen[p] { // a recursion, or it did not take it before
				return false
			}
			seen[p] = true
			inner := *r
			inner.info, inner.guard, inner.result = fc.Info, nil, false
			inner.v = fn.Origin().Signature().Params().At(i)
			return inner.gone(fc.Func.Body, seen)
		}
	}
	t := sig.Params().At(i).Type()
	if s, ok := t.(*types.Slice); ok && variadic {
		t = s.Elem()
	}
	_, ok = releasedBy(t, r.release)
	return ok
}

// releasedBy reports whether a value of type t is released with the method: its
// own, or that of the field it returns. Only exported fields count.
func releasedBy(t types.Type, method string) (field string, ok bool) {
	has := func(t types.Type) bool {
		obj, _, _ := types.LookupFieldOrMethod(t, true, nil, method)
		_, ok := obj.(*types.Func)
		return ok
	}
	if has(t) {
		return "", true
	}
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if s, ok := t.Underlying().(*types.Struct); ok {
		for f := range s.Fields() {
			if f.Exported() && !f.Embedded() && has(f.Type()) {
				return f.Name(), true
			}
		}
	}
	return "", false
}

// calledFunc returns the function or method that is called, or nil if it is
// not known, as for a function in a variable.
func calledFunc(info *types.Info, call *ast.CallExpr) *types.Func {
	fun := ast.Unparen(call.Fun)
	switch f := fun.(type) { // f[int](x)
	case *ast.IndexExpr:
		fun = f.X
	case *ast.IndexListExpr:
		fun = f.X
	}
	var id *ast.Ident
	switch f := fun.(type) {
	case *ast.Ident:
		id = f
	case *ast.SelectorExpr:
		id = f.Sel
	default:
		return nil
	}
	fn, _ := info.Uses[id].(*types.Func)
	return fn
}
