// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"github.com/trendvidia/caliper/pkg/analysis/cfg"
)

// lockRef names a mutex by the variable it is reached from and the fields
// between: c.state.mu is the variable c and the path ".state.mu", and a
// mutex that is a variable has an empty path. Two refs are equal when they
// name the same mutex, as long as the variable was not assigned between.
type lockRef struct {
	base types.Object
	path string
}

// lockRefOf returns the ref e names, itself or through & or *. It has none
// when a call or an index is on the way, as in s.shards[i].mu: which mutex
// that is depends on more than the variable.
func lockRefOf(info *types.Info, e ast.Expr) (lockRef, bool) {
	switch e := ast.Unparen(e).(type) {
	case *ast.Ident:
		v, ok := info.Uses[e].(*types.Var)
		return lockRef{base: v}, ok
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			return lockRefOf(info, e.X)
		}
	case *ast.StarExpr:
		return lockRefOf(info, e.X)
	case *ast.SelectorExpr:
		if v, ok := info.Uses[e.Sel].(*types.Var); ok && !v.IsField() {
			return lockRef{base: v}, true // pkg.Mu
		}
		if s := info.Selections[e]; s == nil || s.Kind() != types.FieldVal {
			return lockRef{}, false
		}
		ref, ok := lockRefOf(info, e.X)
		ref.path += "." + e.Sel.Name
		return ref, ok
	}
	return lockRef{}, false
}

// lockCall is a statement mutex.Lock(), or one of its three relatives, or the
// defer of one.
type lockCall struct {
	ref    lockRef
	name   string // the mutex as the source writes it
	method string // Lock, Unlock, RLock or RUnlock
	pos    token.Pos
	recv   ast.Expr // what stands before the dot
}

// lockedVar returns the field or variable l locks, whichever value it is a
// field of.
func lockedVar(info *types.Info, l lockCall) types.Object {
	switch e := ast.Unparen(l.recv).(type) {
	case *ast.Ident:
		return info.Uses[e]
	case *ast.SelectorExpr:
		if v, ok := info.Uses[e.Sel].(*types.Var); ok {
			return v.Origin()
		}
	}
	return nil
}

func (l lockCall) unlocks() bool { return l.method == "Unlock" || l.method == "RUnlock" }

// release returns the method that undoes l.
func (l lockCall) release() string {
	if l.method == "RLock" {
		return "RUnlock"
	}
	return "Unlock"
}

// lockMethod returns which of the four n calls, as a statement or a defer,
// on whatever mutex, or "".
func lockMethod(n ast.Node) string {
	sel := lockSelector(n)
	if sel == nil {
		return ""
	}
	return sel.Sel.Name
}

func lockSelector(n ast.Node) *ast.SelectorExpr {
	var call *ast.CallExpr
	switch n := n.(type) {
	case *ast.ExprStmt:
		call, _ = n.X.(*ast.CallExpr)
	case *ast.DeferStmt:
		call = n.Call
	}
	if call == nil {
		return nil
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	switch sel.Sel.Name {
	case "Lock", "Unlock", "RLock", "RUnlock":
		return sel
	}
	return nil
}

// lockCallOf reads n as a lockCall. The method must take and return nothing:
// a Lock(ctx) or a Lock() error belongs to some other kind of lock.
func lockCallOf(info *types.Info, n ast.Node) (lockCall, bool) {
	sel := lockSelector(n)
	if sel == nil {
		return lockCall{}, false
	}
	sig, ok := info.TypeOf(sel).(*types.Signature)
	if !ok || sig.Params().Len() > 0 || sig.Results().Len() > 0 {
		return lockCall{}, false
	}
	ref, ok := lockRefOf(info, sel.X)
	return lockCall{ref, types.ExprString(sel.X), sel.Sel.Name, n.Pos(), sel.X}, ok
}

// contains reports whether pred holds for n or a node in it.
func contains(n ast.Node, pred func(ast.Node) bool) bool {
	found := false
	ast.Inspect(n, func(c ast.Node) bool {
		found = found || c != nil && pred(c)
		return !found
	})
	return found
}

// runs is contains for what can release lock. A function literal counts when
// it releases a lock taken outside it: run in a defer or a goroutine, handed
// to a caller. One that takes the lock itself only looks after its own.
func runs(info *types.Info, n ast.Node, lock lockRef, pred func(ast.Node) bool) bool {
	found := false
	ast.Inspect(n, func(c ast.Node) bool {
		if lit, ok := c.(*ast.FuncLit); ok && contains(lit.Body, func(n ast.Node) bool {
			l, ok := lockCallOf(info, n)
			return ok && !l.unlocks() && l.ref == lock
		}) {
			return false
		}
		found = found || c != nil && pred(c)
		return !found
	})
	return found
}

// walkFrom visits the nodes that can run after the i-th of start, in the
// order of the graph and each once; those before it in start come last, when
// a loop leads back. visit returns false to go no further on that path. leave
// is called with the block IDs walked for each way out of the function; the
// defer chain counts as out.
func walkFrom(start *cfg.Block, i int, visit func(ast.Node) bool, leave func(path []int)) {
	type step struct {
		block *cfg.Block
		from  *step
	}
	// scan returns false when visit ended the path in nodes
	scan := func(nodes []ast.Node) bool {
		for _, n := range nodes {
			if !visit(n) {
				return false
			}
		}
		return true
	}
	if !scan(start.Nodes[i+1:]) {
		return
	}
	seen := make(map[*cfg.Block]bool)
	queue := []*step{{block: start}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, succ := range cur.block.Succs {
			if seen[succ] {
				continue
			}
			seen[succ] = true
			next := &step{succ, cur}
			switch succ.Kind {
			case cfg.BlockExit, cfg.BlockReturn, cfg.BlockDefer:
				if leave != nil {
					var path []int
					for s := next; s != nil; s = s.from {
						path = append([]int{s.block.ID}, path...)
					}
					leave(path)
				}
				continue
			}
			nodes := succ.Nodes
			if succ == start {
				nodes = nodes[:i+1]
				scan(nodes)
				continue
			}
			if scan(nodes) {
				queue = append(queue, next)
			}
		}
	}
}

// beforeEntry returns a block for walkFrom to walk a whole function from.
func beforeEntry(g *cfg.Graph) *cfg.Block {
	return &cfg.Block{Nodes: []ast.Node{nil}, Succs: []*cfg.Block{g.Entry}}
}

// exitsHolding returns the ways out of the function from the lock at the i-th
// node of block that pass nothing released accepts.
func exitsHolding(info *types.Info, g *cfg.Graph, block *cfg.Block, i int, ref lockRef, released func(ast.Node) bool) []cfg.PathResult {
	// a defer made before the Lock() runs on every way out too
	lock := block.Nodes[i]
	for _, b := range g.Blocks {
		if b.Kind == cfg.BlockDefer {
			for _, n := range b.Nodes {
				if n.Pos() < lock.Pos() && runs(info, n, ref, released) {
					return nil
				}
			}
		}
	}
	var exits []cfg.PathResult
	walkFrom(block, i,
		func(n ast.Node) bool { return !runs(info, n, ref, released) },
		func(path []int) { exits = append(exits, cfg.PathResult{Path: path}) })
	return exits
}

// heldAtEntry reports whether the function releases lock's mutex before it
// takes it, so that it must have been called with the mutex held.
func heldAtEntry(ctx *TemplateContext, lock lockCall) bool {
	held := false
	walkFrom(beforeEntry(ctx.CFG), 0, func(n ast.Node) bool {
		l, ok := lockCallOf(ctx.Func.Info, n)
		if _, deferred := n.(*ast.DeferStmt); deferred || !ok || l.ref != lock.ref {
			// TryLock takes it too, wherever the call stands
			return !contains(n, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "TryLock" && sel.Sel.Name != "TryRLock" {
					return false
				}
				ref, ok := lockRefOf(ctx.Func.Info, sel.X)
				return ok && ref == lock.ref
			})
		}
		held = held || l.method == lock.release()
		return false
	}, nil)
	return held
}

// relockedWhileHeld returns a Lock() or RLock() of lock's mutex that can be
// reached from it before a release, or nil. Two RLock()s are left alone. The
// mutex has to be the same one both times, so its variable must not be
// assigned in the function, nor be one a loop declares anew.
func relockedWhileHeld(ctx *TemplateContext, block *cfg.Block, i int, lock lockCall, released func(ast.Node) bool) *lockCall {
	info, ref := ctx.Func.Info, lock.ref
	if !fixedRef(ctx, ref) {
		return nil
	}
	var again *lockCall
	walkFrom(block, i, func(n ast.Node) bool {
		if again != nil {
			return false
		}
		if _, deferred := n.(*ast.DeferStmt); deferred {
			return true // runs on the way out
		}
		if runs(info, n, ref, released) {
			return false
		}
		l, ok := lockCallOf(ctx.Func.Info, n)
		if ok && !l.unlocks() && l.ref == lock.ref && (l.method == "Lock" || lock.method == "Lock") {
			again = &l
			return false
		}
		return true
	}, nil)
	return again
}

// fixedRef reports whether ref names one mutex throughout the function: its
// variable comes from outside the body, nothing in the body assigns it, and
// the mutex is the variable or one of its fields.
func fixedRef(ctx *TemplateContext, ref lockRef) bool {
	body := ctx.Func.Func.Body
	if strings.Count(ref.path, ".") > 1 || body.Pos() <= ref.base.Pos() && ref.base.Pos() < body.End() {
		return false
	}
	return !contains(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return false
		}
		for _, l := range as.Lhs {
			if id, ok := l.(*ast.Ident); ok && ctx.Func.Info.Uses[id] == ref.base {
				return true
			}
		}
		return false
	})
}
