// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"go/ast"
	"go/types"
	"strings"

	"github.com/trendvidia/caliper/pkg/analysis/cfg"
)

// unlockHelpers answers whether a call releases a mutex its caller holds, by
// reading the called function. It follows calls to functions and methods
// declared in the same package, and no others.
type unlockHelpers struct {
	ctx   *TemplateContext
	decls map[*types.Func]*ast.FuncDecl
}

func newUnlockHelpers(ctx *TemplateContext) *unlockHelpers {
	h := &unlockHelpers{ctx: ctx, decls: make(map[*types.Func]*ast.FuncDecl)}
	if ctx.Func.Pkg == nil || ctx.Func.Info == nil {
		return h
	}
	for _, file := range ctx.Func.Pkg.Syntax {
		for _, d := range file.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				if fn, ok := ctx.Func.Info.Defs[fd.Name].(*types.Func); ok {
					h.decls[fn] = fd
				}
			}
		}
	}
	return h
}

// releases reports whether call unlocks mutex, as the caller names it, by
// unlockMethod on every path through the function it calls, and leaves it
// unlocked. The function may take the mutex again after the release, as long
// as it releases that too; one that takes it first deadlocks, and is no
// release.
func (h *unlockHelpers) releases(call *ast.CallExpr, mutex lockRef, unlockMethod string) bool {
	return h.follow(call, mutex, unlockMethod, make(map[*ast.FuncDecl]bool))
}

func (h *unlockHelpers) follow(call *ast.CallExpr, mutex lockRef, unlockMethod string, active map[*ast.FuncDecl]bool) bool {
	decl := h.declOf(call)
	if decl == nil || active[decl] {
		return false
	}
	inner, ok := h.nameInside(call, decl, mutex)
	if !ok {
		return false
	}
	active[decl] = true
	defer delete(active, decl)

	info := h.ctx.Func.Info
	released := func(n ast.Node) bool {
		if l, ok := lockCallOf(info, n); ok {
			return l.ref == inner && l.method == unlockMethod
		}
		c, ok := n.(*ast.CallExpr)
		return ok && h.follow(c, inner, unlockMethod, active)
	}
	// A function no path leaves has no path that misses the unlock either,
	// so the unlock has to be there.
	if !runs(info, decl.Body, inner, released) {
		return false
	}
	takes := func(n ast.Node) bool {
		l, ok := lockCallOf(info, n)
		return ok && l.ref == inner && !l.unlocks()
	}
	g := cfg.Build(h.ctx.Fset, decl, info)
	held := false
	walkFrom(beforeEntry(g), 0, func(n ast.Node) bool {
		held = held || takes(n)
		return !held && !runs(info, n, inner, released)
	}, func([]int) { held = true })
	for _, b := range g.Blocks {
		for i, n := range b.Nodes {
			held = held || takes(n) && len(exitsHolding(info, g, b, i, inner, released)) > 0
		}
	}
	return !held
}

// declOf returns the declaration of the function call names, or nil when it
// is not declared in this package: another package's, a function value or an
// interface's method.
func (h *unlockHelpers) declOf(call *ast.CallExpr) *ast.FuncDecl {
	fun := ast.Unparen(call.Fun)
	switch f := fun.(type) { // f[T](x)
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
	fn, ok := h.ctx.Func.Info.Uses[id].(*types.Func)
	if !ok {
		return nil
	}
	return h.decls[fn.Origin()]
}

// nameInside returns what the caller's mutex is called inside decl: the same
// when it is reached from a package-level variable, or from the receiver or a
// parameter when call passes the mutex or something it is a field of. It is
// false when decl is not given the mutex.
func (h *unlockHelpers) nameInside(call *ast.CallExpr, decl *ast.FuncDecl, mutex lockRef) (lockRef, bool) {
	info := h.ctx.Func.Info
	if pkg := mutex.base.Pkg(); pkg != nil && mutex.base.Parent() == pkg.Scope() {
		return mutex, true
	}
	// through returns mutex as reached from name, which holds passed
	through := func(passed ast.Expr, name *ast.Ident) (lockRef, bool) {
		ref, ok := lockRefOf(info, passed)
		if !ok || ref.base != mutex.base {
			return lockRef{}, false
		}
		rest, ok := strings.CutPrefix(mutex.path, ref.path)
		if !ok || info.Defs[name] == nil {
			return lockRef{}, false
		}
		return lockRef{info.Defs[name], rest}, true
	}
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && decl.Recv != nil {
		if names := decl.Recv.List[0].Names; len(names) == 1 {
			if ref, ok := through(sel.X, names[0]); ok {
				return ref, true
			}
		}
	}
	i := 0
	for _, field := range decl.Type.Params.List {
		for _, name := range field.Names {
			if i < len(call.Args) {
				if ref, ok := through(call.Args[i], name); ok {
					return ref, true
				}
			}
			i++
		}
	}
	return lockRef{}, false
}

// takenForCaller reports whether the function being analyzed takes lock for
// its caller to release: it never releases the mutex itself, and a function
// of the package that calls it releases that field and does not take it.
func (h *unlockHelpers) takenForCaller(ctx *TemplateContext, lock lockCall) bool {
	info := ctx.Func.Info
	field := lockedVar(info, lock)
	uses := func(body ast.Node, unlocks bool) bool {
		return contains(body, func(n ast.Node) bool {
			l, ok := lockCallOf(info, n)
			return ok && l.unlocks() == unlocks && lockedVar(info, l) == field
		})
	}
	if field == nil || uses(ctx.Func.Func.Body, true) {
		return false
	}
	for _, d := range h.decls {
		if d == ctx.Func.Func || !uses(d.Body, true) || uses(d.Body, false) {
			continue
		}
		if contains(d.Body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			return ok && h.declOf(c) == ctx.Func.Func
		}) {
			return true
		}
	}
	return false
}
