// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"github.com/trendvidia/caliper/pkg/analysis/cfg"
)

// GoroutineLeak detects goroutines started with go func() that hold an
// endless loop nothing can leave. What leaves a loop is listed at
// [leavesLoop].
type GoroutineLeak struct{}

func (gl *GoroutineLeak) Name() string { return "goroutine_leak" }

func (gl *GoroutineLeak) Analyze(ctx *TemplateContext) []Finding {
	if ctx.Func.Func.Body == nil {
		return nil
	}

	var findings []Finding

	sourceNodes(ctx.CFG, func(_ *cfg.Block, node ast.Node) {
		findings = append(findings, gl.checkNode(ctx, node)...)
	})

	return findings
}

func (gl *GoroutineLeak) checkNode(ctx *TemplateContext, node ast.Node) []Finding {
	var findings []Finding

	ast.Inspect(node, func(n ast.Node) bool {
		goStmt, ok := n.(*ast.GoStmt)
		if !ok {
			return true
		}

		funcLit, ok := goStmt.Call.Fun.(*ast.FuncLit)
		if !ok {
			return true
		}

		if funcLit.Body == nil {
			return true
		}

		// A goroutine that does finite work and returns is not a leak; only
		// an endless loop with no way out is.
		if !hasInescapableLoop(funcLit.Body, ctx.Func.Info) {
			return true
		}

		// Also check if the goroutine receives a context.Context parameter
		// and report if the caller's context might not be cancellable.
		contextWarning := ""
		if receivesContext(funcLit) {
			contextWarning = "; it receives a context.Context, but does not return when that is done"
		}

		findings = append(findings, Finding{
			Kind:     "goroutine_leak",
			Severity: "warning",
			Message: fmt.Sprintf(
				"goroutine never terminates: endless loop that no return, break or goto leaves%s",
				contextWarning,
			),
			Location:   ctx.Engine.LocationOf(goStmt.Pos()),
			Suggestion: "Return from the loop on a signal: a case <-ctx.Done() or a done channel that returns, or a for-range over a channel its sender closes",
		})

		return true
	})

	return findings
}

// hasInescapableLoop reports whether body holds an endless loop that nothing
// in it can leave. A function literal called where it stands is part of the
// body; any other literal runs elsewhere, if at all.
func hasInescapableLoop(body *ast.BlockStmt, info *types.Info) bool {
	calledHere := make(map[*ast.FuncLit]bool)
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch n := n.(type) {
		case *ast.GoStmt:
			return false // its own goroutine, checked on its own
		case *ast.CallExpr:
			if lit, ok := ast.Unparen(n.Fun).(*ast.FuncLit); ok {
				calledHere[lit] = true
			}
		case *ast.FuncLit:
			return calledHere[n]
		case *ast.ForStmt:
			if isEndless(n) && !leavesLoop(body, n, info) {
				found = true
			}
		}
		return !found
	})
	return found
}

// isEndless reports whether a for statement has no condition to end it:
// `for {`, `for ;; i++ {` or `for true {`.
func isEndless(loop *ast.ForStmt) bool {
	if loop.Cond == nil {
		return true
	}
	ident, ok := loop.Cond.(*ast.Ident)
	return ok && ident.Name == "true"
}

// leavesLoop reports whether something in loop can leave it: a return, a
// break, goto or labeled continue whose target is outside it, or a call that
// does not come back. Nested function literals don't count, since leaving
// one of those leaves only the literal. outer is a block around the loop,
// searched for the labels of the statements that enclose it.
func leavesLoop(outer *ast.BlockStmt, loop *ast.ForStmt, info *types.Info) bool {
	// labels declared inside the loop: a jump to one of them stays in it
	inside := make(map[string]bool)
	ast.Inspect(loop.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if l, ok := n.(*ast.LabeledStmt); ok {
			inside[l.Label.Name] = true
		}
		return true
	})
	own := labelOf(outer, loop)

	leaves := false
	// nested is how many statements between n and the loop take an
	// unlabeled break for themselves
	var visit func(n ast.Node, nested int)
	visit = func(root ast.Node, nested int) {
		ast.Inspect(root, func(n ast.Node) bool {
			if leaves || n == nil {
				return false
			}
			switch n := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.GoStmt, *ast.DeferStmt:
				return false // neither call runs as part of the loop
			case *ast.ReturnStmt:
				leaves = true
			case *ast.BranchStmt:
				switch {
				case n.Label == nil:
					leaves = n.Tok == token.BREAK && nested == 0
				case n.Label.Name == own:
					// continue stays; goto starts the loop again
					leaves = n.Tok == token.BREAK
				default:
					leaves = !inside[n.Label.Name]
				}
			case *ast.CallExpr:
				leaves = neverReturns(n, info)
			case *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
				if n != root {
					visit(n, nested+1)
					return false
				}
			}
			return !leaves
		})
	}
	visit(loop.Body, 0)
	return leaves
}

// labelOf returns the label on loop, or "".
func labelOf(outer *ast.BlockStmt, loop *ast.ForStmt) string {
	label := ""
	ast.Inspect(outer, func(n ast.Node) bool {
		if l, ok := n.(*ast.LabeledStmt); ok && l.Stmt == loop {
			label = l.Label.Name
		}
		return label == ""
	})
	return label
}

// neverReturns reports whether a call ends the goroutine or the process:
// panic, os.Exit, runtime.Goexit, or a method or function named as the
// loggers and testing name theirs (Fatal, Fatalf, Panicln, FailNow).
func neverReturns(call *ast.CallExpr, info *types.Info) bool {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		if fun.Name != "panic" {
			return false
		}
		if info == nil {
			return true
		}
		_, builtin := info.Uses[fun].(*types.Builtin)
		return builtin
	case *ast.SelectorExpr:
		switch name := fun.Sel.Name; name {
		case "Exit", "Goexit":
			pkg, ok := fun.X.(*ast.Ident)
			return ok && (pkg.Name == "os" || pkg.Name == "runtime" || pkg.Name == "syscall")
		case "FailNow":
			return true
		default:
			return strings.HasPrefix(name, "Fatal") || name == "Panic" || name == "Panicf" || name == "Panicln"
		}
	}
	return false
}

// receivesContext checks if a FuncLit has a context.Context parameter.
func receivesContext(fn *ast.FuncLit) bool {
	if fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, field := range fn.Type.Params.List {
		if isContextType(field.Type) {
			return true
		}
	}
	return false
}

// isContextType checks if a type expression looks like context.Context.
func isContextType(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if ident, ok := sel.X.(*ast.Ident); ok {
		return ident.Name == "context" && sel.Sel.Name == "Context"
	}
	return false
}
