// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package transform

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/printer"
	"go/token"
	"go/types"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"

	"golang.org/x/tools/go/ast/astutil"

	"github.com/trendvidia/caliper/pkg/analysis"
	"github.com/trendvidia/caliper/pkg/analysis/patterns"
	"github.com/trendvidia/caliper/pkg/analysis/templates"
)

// Change describes a single transformation applied to a file.
type Change struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Before  string `json:"before"`  // original code fragment
	After   string `json:"after"`   // transformed code fragment
	Applied bool   `json:"applied"` // true if actually written (false in preview)
}

// Result is the outcome of a transformation.
type Result struct {
	Changes []Change `json:"changes"`
	Files   int      `json:"files_affected"`
	Total   int      `json:"total_changes"`
	Preview bool     `json:"preview"` // true if no changes were written

	// CompileErrors are those the changed code has. The code had none: a
	// package with errors is not transformed.
	CompileErrors []string `json:"compile_errors,omitempty"`

	edits []edit // in the order of the file names
}

// Rewriter applies pattern-based transformations.
type Rewriter struct {
	// InFile, if set, limits the changes to the files it reports true for.
	InFile func(file string) bool
	// AllowErrors makes Apply write code that does not compile.
	AllowErrors bool

	match   *patterns.Pattern
	replace *patterns.Pattern
	engine  *analysis.Engine
}

// NewRewriter creates a rewriter that replaces `match` with `replace`.
func NewRewriter(engine *analysis.Engine, matchPat, replacePat string) (*Rewriter, error) {
	m, err := patterns.Compile(matchPat)
	if err != nil {
		return nil, fmt.Errorf("compiling match pattern: %w", err)
	}
	r, err := patterns.Compile(replacePat)
	if err != nil {
		return nil, fmt.Errorf("compiling replace pattern: %w", err)
	}
	return &Rewriter{
		match:   m,
		replace: r,
		engine:  engine,
	}, nil
}

// ConstrainTypes limits the matches to those whose metavariables have the given
// types; see [patterns.Pattern.ConstrainTypes].
func (rw *Rewriter) ConstrainTypes(types map[string]string) error {
	match, err := rw.match.ConstrainTypes(types)
	if err != nil {
		return err
	}
	rw.match = match
	return nil
}

// Preview shows what would change without applying.
func (rw *Rewriter) Preview() (*Result, error) {
	return rw.run(true)
}

// Apply executes the transformation and writes files. If the changed code does
// not compile it writes none and returns a [*CompileError], unless
// AllowErrors is set.
func (rw *Rewriter) Apply() (*Result, error) {
	return rw.run(false)
}

func (rw *Rewriter) run(preview bool) (*Result, error) {
	changes, files, undo := rw.rewrite()
	defer undo()
	edits, err := printFiles(rw.engine, files)
	if err != nil {
		return nil, err
	}
	return finish(rw.engine, &Result{Changes: changes, Preview: preview, edits: edits}, rw.AllowErrors)
}

// rewrite replaces the matches in the syntax of the engine, and returns the
// changed files by their name. The engine outlives the transformation, so undo
// has to be called once they are printed.
func (rw *Rewriter) rewrite() (changes []Change, files map[string]*ast.File, undo func()) {
	files = make(map[string]*ast.File)
	var undos []func()
	for _, pkg := range rw.engine.Packages() {
		for _, file := range pkg.Syntax {
			filename := rw.engine.LocationOf(file.Pos()).File
			if rw.InFile != nil && !rw.InFile(filename) {
				continue
			}
			if c, undo := rw.transformFile(file, pkg.TypesInfo, filename); len(c) > 0 {
				changes = append(changes, c...)
				files[filename] = file
				undos = append(undos, undo)
			}
		}
	}
	return changes, files, func() {
		for _, undo := range undos {
			undo()
		}
	}
}

func (rw *Rewriter) transformFile(file *ast.File, info *types.Info, filename string) (changes []Change, undo func()) {
	var before, after []ast.Node // what was replaced, and by what

	astutil.Apply(file, func(c *astutil.Cursor) bool {
		n := c.Node()
		if n == nil {
			return true
		}

		bindings := rw.match.MatchNode(n, info)
		if bindings == nil {
			return true
		}

		// Build the replacement node using bindings.
		replacement := rw.buildReplacement(bindings)
		if replacement == nil {
			return true
		}

		changes = append(changes, Change{
			File:   filename,
			Line:   rw.engine.Fset().Position(n.Pos()).Line,
			Before: nodeText(rw.engine.Fset(), n),
			After:  nodeText(rw.engine.Fset(), replacement),
		})
		before, after = append(before, n), append(after, replacement)
		c.Replace(replacement)

		return false // don't recurse into matched/replaced node
	}, nil)

	return changes, func() {
		// The same walk meets the replacements in the same order. One node can
		// stand in several places, so the order tells them apart.
		i := 0
		astutil.Apply(file, func(c *astutil.Cursor) bool {
			if i == len(after) || c.Node() != after[i] {
				return i < len(after)
			}
			c.Replace(before[i])
			i++
			return false
		}, nil)
	}
}

func (rw *Rewriter) buildReplacement(bindings *patterns.Bindings) ast.Node {
	// Clone the replace pattern's AST and substitute metavariables
	// with their bound values from the match.
	if bindings == nil {
		return nil
	}
	return substituteBindings(rw.replace, bindings)
}

// substituteBindings creates a new AST from the replace pattern with
// metavariables replaced by their bound values.
func substituteBindings(replace *patterns.Pattern, bindings *patterns.Bindings) ast.Node {
	if replace == nil || bindings == nil {
		return nil
	}
	return cloneAndSubstitute(replace.Node(), *bindings)
}

// cloneAndSubstitute deep-clones an AST node, replacing metavariable
// references with their bound values from the match.
func cloneAndSubstitute(node ast.Node, bindings patterns.Bindings) ast.Node {
	if node == nil {
		return nil
	}

	// Check if this node is a metavariable reference.
	if ident, ok := node.(*ast.Ident); ok {
		if name, isMeta := metavarName(ident.Name); isMeta {
			if b, exists := bindings[name]; exists && b.Node != nil {
				return cloneNode(b.Node)
			}
		}
	}

	switch n := node.(type) {
	case *ast.Ident:
		return &ast.Ident{Name: n.Name}

	case *ast.BasicLit:
		return &ast.BasicLit{Kind: n.Kind, Value: n.Value}

	case *ast.CallExpr:
		fun := cloneAndSubstitute(n.Fun, bindings)
		args := substituteExprList(n.Args, bindings)
		return &ast.CallExpr{
			Fun:      fun.(ast.Expr),
			Args:     args,
			Ellipsis: n.Ellipsis,
		}

	case *ast.SelectorExpr:
		x := cloneAndSubstitute(n.X, bindings).(ast.Expr)
		sel := cloneAndSubstitute(n.Sel, bindings).(*ast.Ident)
		return &ast.SelectorExpr{X: x, Sel: sel}

	case *ast.BinaryExpr:
		x := cloneAndSubstitute(n.X, bindings).(ast.Expr)
		y := cloneAndSubstitute(n.Y, bindings).(ast.Expr)
		return &ast.BinaryExpr{X: x, Op: n.Op, Y: y}

	case *ast.UnaryExpr:
		x := cloneAndSubstitute(n.X, bindings).(ast.Expr)
		return &ast.UnaryExpr{Op: n.Op, X: x}

	case *ast.ParenExpr:
		x := cloneAndSubstitute(n.X, bindings).(ast.Expr)
		return &ast.ParenExpr{X: x}

	case *ast.StarExpr:
		x := cloneAndSubstitute(n.X, bindings).(ast.Expr)
		return &ast.StarExpr{X: x}

	case *ast.IndexExpr:
		x := cloneAndSubstitute(n.X, bindings).(ast.Expr)
		index := cloneAndSubstitute(n.Index, bindings).(ast.Expr)
		return &ast.IndexExpr{X: x, Index: index}

	case *ast.CompositeLit:
		var typ ast.Expr
		if n.Type != nil {
			typ = cloneAndSubstitute(n.Type, bindings).(ast.Expr)
		}
		elts := substituteExprList(n.Elts, bindings)
		return &ast.CompositeLit{Type: typ, Elts: elts}

	case *ast.KeyValueExpr:
		key := cloneAndSubstitute(n.Key, bindings).(ast.Expr)
		value := cloneAndSubstitute(n.Value, bindings).(ast.Expr)
		return &ast.KeyValueExpr{Key: key, Value: value}

	case *ast.AssignStmt:
		lhs := substituteExprList(n.Lhs, bindings)
		rhs := substituteExprList(n.Rhs, bindings)
		return &ast.AssignStmt{Lhs: lhs, Tok: n.Tok, Rhs: rhs}

	case *ast.ExprStmt:
		x := cloneAndSubstitute(n.X, bindings).(ast.Expr)
		return &ast.ExprStmt{X: x}

	case *ast.ReturnStmt:
		results := substituteExprList(n.Results, bindings)
		return &ast.ReturnStmt{Results: results}

	case *ast.IfStmt:
		var init ast.Stmt
		if n.Init != nil {
			init = cloneAndSubstitute(n.Init, bindings).(ast.Stmt)
		}
		cond := cloneAndSubstitute(n.Cond, bindings).(ast.Expr)
		body := cloneAndSubstitute(n.Body, bindings).(*ast.BlockStmt)
		var els ast.Stmt
		if n.Else != nil {
			els = cloneAndSubstitute(n.Else, bindings).(ast.Stmt)
		}
		return &ast.IfStmt{Init: init, Cond: cond, Body: body, Else: els}

	case *ast.BlockStmt:
		var list []ast.Stmt
		for _, s := range n.List {
			list = append(list, cloneAndSubstitute(s, bindings).(ast.Stmt))
		}
		return &ast.BlockStmt{List: list}

	default:
		// For unhandled node types, return as-is (no metavars expected).
		return node
	}
}

// substituteExprList clones and substitutes a list of expressions,
// expanding variadic bindings inline.
func substituteExprList(exprs []ast.Expr, bindings patterns.Bindings) []ast.Expr {
	var result []ast.Expr
	for _, expr := range exprs {
		if ident, ok := expr.(*ast.Ident); ok {
			if name, isMeta := metavarName(ident.Name); isMeta {
				if b, exists := bindings[name]; exists && b.Node != nil {
					// For variadic bindings, the bound node might be
					// a wrapper — but single nodes just get appended.
					result = append(result, cloneNode(b.Node).(ast.Expr))
					continue
				}
			}
		}
		result = append(result, cloneAndSubstitute(expr, bindings).(ast.Expr))
	}
	return result
}

// metavarName extracts the user-visible metavariable name from an internal
// identifier. Returns ("", false) if it's not a metavariable.
func metavarName(name string) (string, bool) {
	if strings.HasPrefix(name, "__meta_variadic_") {
		return strings.TrimPrefix(name, "__meta_variadic_"), true
	}
	if strings.HasPrefix(name, "__meta_") {
		n := strings.TrimPrefix(name, "__meta_")
		if n == "wildcard" {
			return "_", true
		}
		return n, true
	}
	return "", false
}

// cloneNode deep-clones an AST node without substitution.
func cloneNode(node ast.Node) ast.Node {
	if node == nil {
		return nil
	}
	switch n := node.(type) {
	case *ast.Ident:
		return &ast.Ident{Name: n.Name}
	case *ast.BasicLit:
		return &ast.BasicLit{Kind: n.Kind, Value: n.Value}
	case *ast.CallExpr:
		args := make([]ast.Expr, len(n.Args))
		for i, a := range n.Args {
			args[i] = cloneNode(a).(ast.Expr)
		}
		return &ast.CallExpr{
			Fun:      cloneNode(n.Fun).(ast.Expr),
			Args:     args,
			Ellipsis: n.Ellipsis,
		}
	case *ast.SelectorExpr:
		return &ast.SelectorExpr{
			X:   cloneNode(n.X).(ast.Expr),
			Sel: cloneNode(n.Sel).(*ast.Ident),
		}
	case *ast.BinaryExpr:
		return &ast.BinaryExpr{
			X: cloneNode(n.X).(ast.Expr), Op: n.Op, Y: cloneNode(n.Y).(ast.Expr),
		}
	case *ast.UnaryExpr:
		return &ast.UnaryExpr{Op: n.Op, X: cloneNode(n.X).(ast.Expr)}
	case *ast.ParenExpr:
		return &ast.ParenExpr{X: cloneNode(n.X).(ast.Expr)}
	case *ast.StarExpr:
		return &ast.StarExpr{X: cloneNode(n.X).(ast.Expr)}
	case *ast.IndexExpr:
		return &ast.IndexExpr{
			X: cloneNode(n.X).(ast.Expr), Index: cloneNode(n.Index).(ast.Expr),
		}
	case *ast.CompositeLit:
		var typ ast.Expr
		if n.Type != nil {
			typ = cloneNode(n.Type).(ast.Expr)
		}
		elts := make([]ast.Expr, len(n.Elts))
		for i, e := range n.Elts {
			elts[i] = cloneNode(e).(ast.Expr)
		}
		return &ast.CompositeLit{Type: typ, Elts: elts}
	case *ast.KeyValueExpr:
		return &ast.KeyValueExpr{
			Key: cloneNode(n.Key).(ast.Expr), Value: cloneNode(n.Value).(ast.Expr),
		}
	case *ast.ExprStmt:
		return &ast.ExprStmt{X: cloneNode(n.X).(ast.Expr)}
	case *ast.AssignStmt:
		lhs := make([]ast.Expr, len(n.Lhs))
		for i, e := range n.Lhs {
			lhs[i] = cloneNode(e).(ast.Expr)
		}
		rhs := make([]ast.Expr, len(n.Rhs))
		for i, e := range n.Rhs {
			rhs[i] = cloneNode(e).(ast.Expr)
		}
		return &ast.AssignStmt{Lhs: lhs, Tok: n.Tok, Rhs: rhs}
	case *ast.ReturnStmt:
		results := make([]ast.Expr, len(n.Results))
		for i, e := range n.Results {
			results[i] = cloneNode(e).(ast.Expr)
		}
		return &ast.ReturnStmt{Results: results}
	default:
		return node
	}
}

func nodeText(fset *token.FileSet, node ast.Node) string {
	var buf bytes.Buffer
	printer.Fprint(&buf, fset, node)
	return buf.String()
}

// --------------------------------------------------------------------------
// API Migration
// --------------------------------------------------------------------------

// MigrationRule is a single old→new mapping in an API migration.
type MigrationRule struct {
	Old             string            `json:"old"`
	New             string            `json:"new"`
	TypeConstraints map[string]string `json:"type_constraints,omitempty"`
}

// APIMigration applies a sequence of transformation rules and updates imports.
type APIMigration struct {
	Rules         []MigrationRule
	UpdateImports bool
	// InFile, if set, limits the changes to the files it reports true for.
	InFile func(file string) bool
	// AllowErrors makes Apply write code that does not compile.
	AllowErrors bool
	engine      *analysis.Engine
}

// NewAPIMigration creates an API migration from a set of rules.
func NewAPIMigration(engine *analysis.Engine, rules []MigrationRule, updateImports bool) *APIMigration {
	return &APIMigration{
		Rules:         rules,
		UpdateImports: updateImports,
		engine:        engine,
	}
}

// Preview shows what the migration would change.
func (am *APIMigration) Preview() (*Result, error) {
	return am.run(true)
}

// Apply executes the migration, or refuses to as [Rewriter.Apply] does.
func (am *APIMigration) Apply() (*Result, error) {
	return am.run(false)
}

func (am *APIMigration) run(preview bool) (*Result, error) {
	result := &Result{Preview: preview}
	files := make(map[string]*ast.File)

	// Each rule sees what the ones before it made.
	for _, rule := range am.Rules {
		rw, err := NewRewriter(am.engine, rule.Old, rule.New)
		if err != nil {
			return nil, fmt.Errorf("rule %q → %q: %w", rule.Old, rule.New, err)
		}
		if err := rw.ConstrainTypes(rule.TypeConstraints); err != nil {
			return nil, fmt.Errorf("rule %q → %q: %w", rule.Old, rule.New, err)
		}
		rw.InFile = am.InFile
		changes, changed, undo := rw.rewrite()
		defer undo() // the last rule first
		result.Changes = append(result.Changes, changes...)
		maps.Copy(files, changed)
	}

	edits, err := printFiles(am.engine, files)
	if err != nil {
		return nil, err
	}
	if am.UpdateImports {
		for i := range edits {
			edits[i].after = fixImports(edits[i].file, edits[i].after)
		}
	}
	result.edits = edits
	return finish(am.engine, result, am.AllowErrors)
}

// --------------------------------------------------------------------------
// Cleanup insertion
// --------------------------------------------------------------------------

// CleanupInserter adds missing defer/cleanup statements for resource leaks.
type CleanupInserter struct {
	AcquirePattern string
	ReleaseMethod  string
	// InFile, if set, limits the changes to the files it reports true for.
	InFile func(file string) bool
	// AllowErrors makes Apply write code that does not compile.
	AllowErrors bool
	engine      *analysis.Engine
}

// NewCleanupInserter creates a cleanup inserter. The only style is "defer",
// which "" stands for. A call before each return was offered as "explicit" and
// came before the resource was used (#99).
func NewCleanupInserter(engine *analysis.Engine, acquire, release, style string) (*CleanupInserter, error) {
	if release == "" {
		release = "Close"
	}
	if style != "" && style != "defer" {
		return nil, fmt.Errorf("cleanup style %q is not supported: a deferred call (\"defer\") runs on every return and on a panic", style)
	}
	return &CleanupInserter{
		AcquirePattern: acquire,
		ReleaseMethod:  release,
		engine:         engine,
	}, nil
}

// Preview shows what cleanup statements would be inserted.
func (ci *CleanupInserter) Preview() (*Result, error) {
	return ci.run(true)
}

// Apply inserts cleanup statements, or refuses to as [Rewriter.Apply] does.
func (ci *CleanupInserter) Apply() (*Result, error) {
	return ci.run(false)
}

func (ci *CleanupInserter) run(preview bool) (*Result, error) {
	tmpl, err := templates.NewResourceLeak(ci.AcquirePattern, ci.ReleaseMethod, true)
	if err != nil {
		return nil, fmt.Errorf("compiling acquire pattern: %w", err)
	}

	leaks := templates.RunTemplate(ci.engine, tmpl)
	if err := tmpl.Err(); err != nil {
		return nil, err
	}

	result := &Result{Preview: preview}

	// For each leak, find the acquisition site and generate a cleanup insertion.
	for _, leak := range leaks {
		if ci.InFile != nil && !ci.InFile(leak.Location.File) {
			continue
		}
		resourceVar := extractResourceVar(leak.Suggestion, ci.ReleaseMethod)
		if resourceVar == "" {
			continue
		}

		cleanup := fmt.Sprintf("defer %s.%s()", resourceVar, ci.ReleaseMethod)

		// Determine insertion line: after the error check following the acquisition.
		insertLine := ci.findInsertionLine(leak.Location)

		change := Change{
			File:   leak.Location.File,
			Line:   insertLine,
			Before: "",
			After:  cleanup,
		}

		result.Changes = append(result.Changes, change)
	}

	result.edits, err = insertLines(result.Changes)
	if err != nil {
		return nil, err
	}
	return finish(ci.engine, result, ci.AllowErrors)
}

// findInsertionLine determines where to insert the cleanup statement.
// It looks for an error check pattern after the acquisition and inserts
// after it. Falls back to inserting on the line after the acquisition.
func (ci *CleanupInserter) findInsertionLine(loc analysis.FileLocation) int {
	src, err := os.ReadFile(loc.File)
	if err != nil {
		return loc.Line + 1
	}

	lines := strings.Split(string(src), "\n")
	acquireLine := loc.Line - 1 // 0-indexed

	// Look for "if err != nil {" pattern in the lines following the acquisition.
	for i := acquireLine + 1; i < len(lines) && i <= acquireLine+3; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "if ") && strings.Contains(trimmed, "!= nil") {
			// Find the closing brace of the if block.
			braceDepth := 0
			for j := i; j < len(lines); j++ {
				braceDepth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
				if braceDepth <= 0 {
					return j + 2 // 1-indexed, after the closing brace
				}
			}
		}
	}

	return loc.Line + 1
}

// insertLines returns the files of changes with the cleanup lines in them.
func insertLines(changes []Change) ([]edit, error) {
	var edits []edit
	// Group by file.
	byFile := make(map[string][]Change)
	for _, c := range changes {
		byFile[c.File] = append(byFile[c.File], c)
	}

	for _, file := range slices.Sorted(maps.Keys(byFile)) {
		fileChanges := byFile[file]
		src, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", file, err)
		}

		lines := strings.Split(string(src), "\n")

		// Sort by line descending so insertions don't shift subsequent line numbers.
		sort.Slice(fileChanges, func(i, j int) bool {
			return fileChanges[i].Line > fileChanges[j].Line
		})

		for _, c := range fileChanges {
			idx := c.Line - 1 // 0-indexed
			if idx < 0 {
				idx = 0
			}
			if idx > len(lines) {
				idx = len(lines)
			}

			// Determine indentation from surrounding code.
			indent := "\t"
			if idx > 0 && idx <= len(lines) {
				indent = extractIndent(lines[idx-1])
			}

			newLine := indent + c.After
			tail := append([]string{newLine}, lines[idx:]...)
			lines = append(lines[:idx], tail...)
		}

		edits = append(edits, edit{file, src, fixImports(file, []byte(strings.Join(lines, "\n")))})
	}

	return edits, nil
}

// extractResourceVar extracts the resource variable name from a suggestion
// string like "Add 'defer f.Close()' after error check".
func extractResourceVar(suggestion, releaseMethod string) string {
	prefix := "defer "
	idx := strings.Index(suggestion, prefix)
	if idx < 0 {
		prefix = "Add 'defer "
		idx = strings.Index(suggestion, prefix)
		if idx < 0 {
			return ""
		}
		idx += len("Add '")
	}

	rest := suggestion[idx+len(prefix):]
	dotIdx := strings.Index(rest, "."+releaseMethod)
	if dotIdx < 0 {
		return ""
	}
	return rest[:dotIdx]
}

// extractIndent returns the leading whitespace of a line.
func extractIndent(line string) string {
	trimmed := strings.TrimLeft(line, " \t")
	return line[:len(line)-len(trimmed)]
}
