// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"go/ast"
	"strings"
)

// ContextMisuse detects misuse of context.Context:
//   - Using context.Background() when a parent context is available
//   - Using context.TODO() in non-TODO situations (optional)
//
// These patterns often indicate that a function is ignoring cancellation
// signals from its caller, which can lead to goroutine leaks and
// unresponsive shutdown behavior.
type ContextMisuse struct {
	FlagTodo bool // also flag context.TODO() usage. Default: true
}

func (cm *ContextMisuse) Name() string { return "context_misuse" }

func (cm *ContextMisuse) Analyze(ctx *TemplateContext) []Finding {
	fn := ctx.Func.Func

	// Don't flag test functions.
	if fn.Name != nil && strings.HasPrefix(fn.Name.Name, "Test") {
		return nil
	}

	if fn.Body == nil {
		return nil
	}

	// Check whether this function has a context.Context parameter.
	hasCtxParam := hasContextParam(fn)

	var findings []Finding
	var stack []ast.Node
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if f := cm.checkCall(ctx, call, stack, hasCtxParam); f != nil {
				findings = append(findings, *f)
			}
		}
		stack = append(stack, n)
		return true
	})
	return findings
}

// hasContextParam checks whether the function has a context.Context parameter.
// It looks both at the type name (via type info if available) and at the
// syntactic name ("context.Context" or "ctx context.Context").
func hasContextParam(fn *ast.FuncDecl) bool {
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

// checkCall checks one call, with the nodes around it.
func (cm *ContextMisuse) checkCall(ctx *TemplateContext, call *ast.CallExpr, parents []ast.Node, hasCtxParam bool) *Finding {
	fn := calledFunc(ctx.Func.Info, call)
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != "context" {
		return nil
	}
	deferred := false
	for _, p := range parents {
		if _, ok := p.(*ast.DeferStmt); ok {
			deferred = true
		}
	}
	// ctx != context.Background() passes nothing on.
	if len(parents) > 0 {
		if _, ok := parents[len(parents)-1].(*ast.BinaryExpr); ok {
			return nil
		}
	}

	switch fn.Name() {
	case "Background":
		// A deferred cleanup runs when the function returns — including
		// because ctx was cancelled or timed out — so passing ctx to it
		// skips the cleanup exactly when it is needed most (pgx's
		// Rollback returns at once on a done context and leaves the
		// connection in a transaction). context.Background(), or a
		// WithTimeout off it, inside a defer is the correct idiom, not
		// a misuse, whether the call is deferred directly or inside a
		// deferred closure (#10). context.TODO() is still a placeholder
		// wherever it sits.
		if !hasCtxParam || deferred {
			return nil
		}
		return &Finding{
			Kind:        "context_misuse",
			Severity:    "warning",
			Message:     "context.Background() used when parent context is available",
			Location:    ctx.Engine.LocationOf(call.Pos()),
			Explanation: "This function accepts a context.Context parameter but creates a new background context, ignoring cancellation signals from the caller.",
			Suggestion:  "Use the parent context parameter instead of context.Background()",
		}

	case "TODO":
		if !cm.FlagTodo {
			return nil
		}
		return &Finding{
			Kind:        "context_misuse",
			Severity:    "warning",
			Message:     "context.TODO() found",
			Location:    ctx.Engine.LocationOf(call.Pos()),
			Explanation: "context.TODO() is intended as a placeholder during development and should be replaced before production.",
			Suggestion:  "Replace context.TODO() with a proper context or context.Background()",
		}
	}

	return nil
}
