// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"

	"github.com/trendvidia/caliper/pkg/analysis/cfg"
)

// LockViolation detects mutex discipline violations:
//   - Lock() without Unlock() on all paths
//   - Lock() of a mutex the function already holds (deadlock)
//   - Lock held across blocking operations
type LockViolation struct {
	CheckBlockingUnderLock bool
}

func (lv *LockViolation) Name() string { return "lock_violation" }

func (lv *LockViolation) Analyze(ctx *TemplateContext) []Finding {
	if ctx.Func.Info == nil || ctx.Func.Func.Body == nil {
		return nil
	}
	helpers := newUnlockHelpers(ctx)
	check := func(ctx *TemplateContext) []Finding {
		findings := lv.checkHeld(ctx, helpers)
		if lv.CheckBlockingUnderLock {
			findings = append(findings, lv.checkBlockingUnderLock(ctx, helpers)...)
		}
		return findings
	}
	findings := check(ctx)

	// Each function literal runs on its own, so it is checked on its own.
	ast.Inspect(ctx.Func.Func.Body, func(n ast.Node) bool {
		lit, ok := n.(*ast.FuncLit)
		if !ok || !contains(lit.Body, func(n ast.Node) bool { return lockMethod(n) != "" }) {
			return true
		}
		inner, fn := *ctx, *ctx.Func
		fn.Func = &ast.FuncDecl{Name: ast.NewIdent("_literal"), Type: lit.Type, Body: lit.Body}
		inner.Func = &fn
		inner.CFG = cfg.Build(ctx.Fset, fn.Func, fn.Info)
		findings = append(findings, check(&inner)...)
		return true
	})
	return findings
}

// checkHeld finds Lock() calls where Unlock() is missing on some path, and
// Lock() calls reached with the mutex still held.
func (lv *LockViolation) checkHeld(ctx *TemplateContext, helpers *unlockHelpers) []Finding {
	// A type's own Lock method takes its mutex for the caller.
	switch ctx.Func.Func.Name.Name {
	case "Lock", "RLock":
		return nil
	}

	var findings []Finding
	info := ctx.Func.Info

	for _, block := range ctx.CFG.Blocks {
		for i, node := range block.Nodes {
			lock, ok := lockCallOf(info, node)
			if !ok || lock.unlocks() {
				continue
			}
			released := func(n ast.Node) bool {
				l, ok := lockCallOf(info, n)
				return ok && l.ref == lock.ref && l.method == lock.release()
			}
			followed := func(n ast.Node) bool {
				if released(n) {
					return true
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return false
				}
				return helpers.releases(call, lock.ref, lock.release())
			}

			if again := relockedWhileHeld(ctx, block, i, lock, followed); again != nil {
				findings = append(findings, Finding{
					Kind:     "lock_violation",
					Severity: "error",
					Message: fmt.Sprintf("%s.%s() while %s.%s() at line %d is still held: this deadlocks",
						again.name, again.method, lock.name, lock.method, ctx.Engine.LocationOf(node.Pos()).Line),
					Location:    ctx.Engine.LocationOf(again.pos),
					Explanation: "A sync mutex is not reentrant: the second call waits for a release that only this goroutine could make.",
					Suggestion:  fmt.Sprintf("Release it first, or move the locked part to a helper that expects %s to be held", lock.name),
				})
			}

			exits := exitsHolding(info, ctx.CFG, block, i, lock.ref, released)
			if len(exits) == 0 {
				continue
			}
			// The caller may be the one to release it: the method value
			// mutex.Unlock is returned, passed or assigned, or the function
			// was called with the lock held and takes it back.
			if isLockTransferred(ctx, lock) || heldAtEntry(ctx, lock) {
				continue
			}
			if helpers.takenForCaller(ctx, lock) {
				continue
			}
			// Or a function it calls releases it.
			if exits = exitsHolding(info, ctx.CFG, block, i, lock.ref, followed); len(exits) == 0 {
				continue
			}
			findings = append(findings, Finding{
				Kind:     "lock_violation",
				Severity: "error",
				Message: fmt.Sprintf(
					"%s.%s() without matching %s() on %d path(s)",
					lock.name, lock.method, lock.release(), len(exits),
				),
				Location:    ctx.Engine.LocationOf(node.Pos()),
				Explanation: formatPathExplanation(exits),
				Suggestion: fmt.Sprintf(
					"Add 'defer %s.%s()' immediately after %s(), or ensure %s() on all error paths",
					lock.name, lock.release(), lock.method, lock.release(),
				),
				Path: exits[0].Path,
			})
		}
	}

	return findings
}

// checkBlockingUnderLock finds cases where a lock is held while performing
// potentially blocking operations (channel ops, I/O). Each Lock() is reported
// once, for the first such operation.
func (lv *LockViolation) checkBlockingUnderLock(ctx *TemplateContext, helpers *unlockHelpers) []Finding {
	var findings []Finding
	info := ctx.Func.Info

	for _, block := range ctx.CFG.Blocks {
		for i, node := range block.Nodes {
			lock, ok := lockCallOf(info, node)
			if !ok || lock.unlocks() {
				continue
			}
			var blocking ast.Node
			walkFrom(block, i, func(n ast.Node) bool {
				if _, deferred := n.(*ast.DeferStmt); deferred {
					return blocking == nil // runs on the way out
				}
				if blocking != nil || runs(info, n, lock.ref, func(n ast.Node) bool {
					if l, ok := lockCallOf(info, n); ok {
						return l.ref == lock.ref && l.method == lock.release()
					}
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return false
					}
					return helpers.releases(call, lock.ref, lock.release())
				}) {
					return false
				}
				blocking = blockingOp(info, n, lock.ref)
				return blocking == nil
			}, nil)
			if blocking == nil {
				continue
			}
			findings = append(findings, Finding{
				Kind:     "blocking_under_lock",
				Severity: "warning",
				Message: fmt.Sprintf("potentially blocking operation at line %d while %s.%s() is held",
					ctx.Engine.LocationOf(blocking.Pos()).Line, lock.name, lock.method),
				Location:    ctx.Engine.LocationOf(node.Pos()),
				Explanation: "Holding a lock across a blocking operation can cause deadlocks or high contention.",
				Suggestion:  "Consider releasing the lock before the blocking operation and re-acquiring after.",
			})
		}
	}

	return findings
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

// isLockTransferred reports whether the method value that releases lock
// appears in the function body other than called: returned, passed as an
// argument or assigned. That hands the unlock to someone else.
func isLockTransferred(ctx *TemplateContext, lock lockCall) bool {
	called := make(map[ast.Expr]bool)
	transferred := false
	ast.Inspect(ctx.Func.Func.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			called[ast.Unparen(n.Fun)] = true
		case *ast.SelectorExpr:
			if !called[n] && n.Sel.Name == lock.release() {
				ref, ok := lockRefOf(ctx.Func.Info, n.X)
				transferred = transferred || ok && ref == lock.ref
			}
		}
		return !transferred
	})
	return transferred
}

// blockingOp returns the first potentially blocking operation in n, or nil.
// What a function literal does is not done here, nor what a go statement
// starts.
func blockingOp(info *types.Info, n ast.Node, lock lockRef) ast.Node {
	var op ast.Node
	ast.Inspect(n, func(n ast.Node) bool {
		if op != nil {
			return false
		}
		switch n := n.(type) {
		case *ast.FuncLit, *ast.GoStmt:
			return false
		case *ast.SendStmt:
			op = n
		case *ast.UnaryExpr:
			if n.Op == token.ARROW {
				op = n
			}
		case *ast.CallExpr:
			if isBlockingCall(info, n, lock) {
				op = n
			}
		}
		return op == nil
	})
	return op
}

// isBlockingCall goes by the method's name. It passes over
//   - the types whose method of that name only touches memory,
//   - a sync.Cond, whose Wait gives the lock up, and
//   - a stream kept beside the mutex, in the same struct: w.out.Write under
//     w.mu is most often what the mutex is for, one writer at a time.
func isBlockingCall(info *types.Info, call *ast.CallExpr, lock lockRef) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch sel.Sel.Name {
	case "Read", "Write", "Accept", "Dial", "Wait", "Recv", "Send":
		if ref, ok := lockRefOf(info, sel.X); ok && ref.path != "" && lock.path != "" && ref.base == lock.base && sel.Sel.Name != "Wait" {
			return false
		}
	default:
		return false
	}
	if fn, ok := info.Uses[sel.Sel].(*types.Func); ok && fn.Pkg() != nil {
		switch fn.Pkg().Path() {
		case "crypto/rand", "math/rand":
			return false
		}
	}
	t := info.TypeOf(sel.X)
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if named, ok := t.(*types.Named); ok && named.Obj().Pkg() != nil {
		switch named.Obj().Pkg().Path() {
		case "bytes", "strings", "hash":
			return false
		case "sync":
			return named.Obj().Name() != "Cond"
		}
	}
	return true
}
