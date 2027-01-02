// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"go/ast"
	"go/token"
	"go/types"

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

// releases reports whether call unlocks mutex, a variable of the caller, by
// unlockMethod on every path through the function it calls.
//
// A function that also locks the mutex is not a release: it either hands the
// lock back held, or deadlocks.
func (h *unlockHelpers) releases(call *ast.CallExpr, mutex types.Object, unlockMethod string) bool {
	return h.follow(call, mutex, unlockMethod, make(map[*ast.FuncDecl]bool))
}

func (h *unlockHelpers) follow(call *ast.CallExpr, mutex types.Object, unlockMethod string, active map[*ast.FuncDecl]bool) bool {
	if mutex == nil {
		return false
	}
	decl := h.declOf(call)
	if decl == nil || active[decl] {
		return false
	}
	inner := h.nameInside(call, decl, mutex)
	if inner == nil {
		return false
	}
	active[decl] = true
	defer delete(active, decl)

	lockMethod := "Lock"
	if unlockMethod == "RUnlock" {
		lockMethod = "RLock"
	}
	unlocks, locks := false, false
	pred := func(_ *cfg.Block, n ast.Node) bool {
		if h.isLockCallOn(n, inner, unlockMethod) {
			return true
		}
		c, ok := n.(*ast.CallExpr)
		return ok && h.follow(c, inner, unlockMethod, active)
	}
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		if n != nil {
			locks = locks || h.isLockCallOn(n, inner, lockMethod)
			unlocks = unlocks || pred(nil, n)
		}
		return !locks
	})
	// A function no path leaves has no path that misses the unlock either,
	// so the unlock has to be there.
	if locks || !unlocks {
		return false
	}
	g := cfg.Build(h.ctx.Fset, decl, h.ctx.Func.Info)
	return len(cfg.Reachable(g, g.Entry, pred, cfg.AllPaths)) == 0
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

// nameInside returns the variable that holds the caller's mutex inside decl:
// the same one when it is package-level, or the receiver or parameter that
// call passes it as. It is nil when decl is not given the mutex.
func (h *unlockHelpers) nameInside(call *ast.CallExpr, decl *ast.FuncDecl, mutex types.Object) types.Object {
	if mutex.Pkg() != nil && mutex.Parent() == mutex.Pkg().Scope() {
		return mutex
	}
	info := h.ctx.Func.Info
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && decl.Recv != nil && h.refersTo(sel.X, mutex) {
		if names := decl.Recv.List[0].Names; len(names) == 1 {
			return info.Defs[names[0]]
		}
		return nil
	}
	i := 0
	for _, field := range decl.Type.Params.List {
		for _, name := range field.Names {
			if i < len(call.Args) && h.refersTo(call.Args[i], mutex) {
				return info.Defs[name]
			}
			i++
		}
	}
	return nil
}

// refersTo reports whether e is obj or its address.
func (h *unlockHelpers) refersTo(e ast.Expr, obj types.Object) bool {
	e = ast.Unparen(e)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = ast.Unparen(u.X)
	}
	id, ok := e.(*ast.Ident)
	return ok && h.ctx.Func.Info.Uses[id] == obj
}

// isLockCallOn reports whether n is the statement mutex.method() or its defer.
func (h *unlockHelpers) isLockCallOn(n ast.Node, mutex types.Object, method string) bool {
	if name, kind := extractLockCall(n); name == "" || kind != method {
		return false
	}
	return h.ctx.Func.Info.Uses[lockCallReceiver(n)] == mutex
}

// lockCallReceiver returns the identifier before the dot of a statement
// extractLockCall accepts.
func lockCallReceiver(n ast.Node) *ast.Ident {
	var call ast.Expr
	switch n := n.(type) {
	case *ast.ExprStmt:
		call = n.X
	case *ast.DeferStmt:
		call = n.Call
	}
	return call.(*ast.CallExpr).Fun.(*ast.SelectorExpr).X.(*ast.Ident)
}
