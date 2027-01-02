// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"fmt"
	"go/ast"
	"go/types"
	"slices"
	"strings"
)

// SQLInjection detects potential SQL injection vulnerabilities by finding
// calls to database query/exec methods where the query string is built
// via string concatenation or fmt.Sprintf rather than parameterized
// queries.
type SQLInjection struct{}

func (si *SQLInjection) Name() string { return "sql_injection" }

// sqlMethods are the method names that accept a query string as their
// first (or second, for *Context variants) argument.
var sqlMethods = map[string]bool{
	"Query":           true,
	"QueryRow":        true,
	"Exec":            true,
	"QueryContext":    true,
	"ExecContext":     true,
	"QueryRowContext": true,
}

func (si *SQLInjection) Analyze(ctx *TemplateContext) []Finding {
	if ctx.Func.Func.Body == nil {
		return nil
	}
	var findings []Finding
	ast.Inspect(ctx.Func.Func.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if f := si.checkCall(ctx, call); f != nil {
				findings = append(findings, *f)
			}
		}
		return true
	})
	return findings
}

func (si *SQLInjection) checkCall(ctx *TemplateContext, call *ast.CallExpr) *Finding {
	queryArg := sqlQueryArg(ctx.Func.Info, call)
	if queryArg == nil {
		return nil
	}
	severity, unsafe := classifyQuery(ctx.Func.Info, queryArg)
	if !unsafe {
		return nil
	}

	return &Finding{
		Kind:     "sql_injection",
		Severity: severity,
		Message: fmt.Sprintf(
			"potential SQL injection: query string built via %s",
			describeExpr(queryArg),
		),
		Location:   ctx.Engine.LocationOf(queryArg.Pos()),
		Suggestion: "Use parameterized queries with ? placeholders instead of string concatenation",
	}
}

// sqlQueryArg returns the query of a call to one of the SQL methods, or nil.
// It is the first parameter that is a string, as a context or options can come
// before it: pgx has Query(ctx, sql, args...).
func sqlQueryArg(info *types.Info, call *ast.CallExpr) ast.Expr {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !sqlMethods[sel.Sel.Name] {
		return nil
	}
	t := info.TypeOf(call.Fun)
	if t == nil {
		return nil
	}
	sig, ok := t.Underlying().(*types.Signature)
	if !ok {
		return nil
	}
	for i := range min(sig.Params().Len(), len(call.Args)) {
		if b, ok := sig.Params().At(i).Type().Underlying().(*types.Basic); ok && b.Kind() == types.String {
			return call.Args[i]
		}
	}
	return nil
}

// classifyQuery decides whether a query is safe. It returns the severity
// ("error" for one built in the call, "warning" for one in a variable) and
// whether it should be reported.
func classifyQuery(info *types.Info, arg ast.Expr) (string, bool) {
	if isUnsafeExpr(info, arg) {
		return "error", true
	}
	if id, ok := ast.Unparen(arg).(*ast.Ident); ok && info.Types[id].Value == nil && isUnsafeAssignment(info, id) {
		return "warning", true
	}
	return "", false
}

// isFmtSprintf checks whether a call expression is fmt.Sprintf.
func isFmtSprintf(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return ident.Name == "fmt" && sel.Sel.Name == "Sprintf"
}

// isUnsafeAssignment checks if an identifier was assigned from a
// concatenation or fmt.Sprintf call.
func isUnsafeAssignment(info *types.Info, ident *ast.Ident) bool {
	if ident.Obj == nil {
		return false
	}
	switch decl := ident.Obj.Decl.(type) {
	case *ast.AssignStmt:
		// Find the position of this ident in the LHS.
		idx := -1
		for i, lhs := range decl.Lhs {
			if id, ok := lhs.(*ast.Ident); ok && id.Name == ident.Name {
				idx = i
				break
			}
		}
		if idx < 0 || idx >= len(decl.Rhs) {
			// Single RHS expression assigned to single LHS.
			if len(decl.Rhs) == 1 {
				return isUnsafeExpr(info, decl.Rhs[0])
			}
			return false
		}
		return isUnsafeExpr(info, decl.Rhs[idx])
	case *ast.ValueSpec:
		if len(decl.Values) == 1 {
			return isUnsafeExpr(info, decl.Values[0])
		}
	}
	return false
}

// isUnsafeExpr returns true for a query that is built from a value: joined, or
// with fmt.Sprintf. What the compiler takes as a constant is safe, and so is a
// number, in Sprintf or from strconv.
func isUnsafeExpr(info *types.Info, expr ast.Expr) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.BinaryExpr:
		return joinsValue(info, e.X) || joinsValue(info, e.Y)
	case *ast.CallExpr:
		return isFmtSprintf(e) && slices.ContainsFunc(e.Args[1:], func(arg ast.Expr) bool {
			if info.Types[arg].Value != nil {
				return false
			}
			t := info.TypeOf(arg)
			if t == nil {
				return true
			}
			b, ok := t.(*types.Basic) // a named type can have a String method
			return !ok || b.Info()&(types.IsNumeric|types.IsBoolean) == 0
		})
	}
	return false
}

// joinsValue reports whether a part of a joined query is a value that can hold
// any text.
func joinsValue(info *types.Info, part ast.Expr) bool {
	part = ast.Unparen(part)
	if info.Types[part].Value != nil {
		return false
	}
	switch e := part.(type) {
	case *ast.BinaryExpr:
		return joinsValue(info, e.X) || joinsValue(info, e.Y)
	case *ast.CallExpr:
		if isFmtSprintf(e) {
			return isUnsafeExpr(info, e)
		}
		if fn := calledFunc(info, e); fn != nil && fn.Pkg() != nil && fn.Pkg().Path() == "strconv" {
			return fn.Name() != "Itoa" && !strings.HasPrefix(fn.Name(), "Format")
		}
	}
	return true
}

// describeExpr produces a short human-readable description of an expression.
func describeExpr(expr ast.Expr) string {
	switch ast.Unparen(expr).(type) {
	case *ast.BinaryExpr:
		return "string concatenation"
	case *ast.CallExpr:
		return "fmt.Sprintf"
	case *ast.Ident:
		return "variable (traced to unsafe construction)"
	}
	return "dynamic expression"
}
