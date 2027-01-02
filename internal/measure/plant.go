// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"
)

// A plant is one bug put into one function of a module.
type plant struct {
	file       string // absolute
	start, end int    // byte offsets of the replaced text
	text       string // has as many newlines as the text it replaces
	first      int    // lines of the function
	last       int
	pkg        *packages.Package
	args       map[string]any // for the tool, besides path
}

// A kind is a way to plant a bug that one tool should find.
type kind struct {
	name string
	tool string
	args map[string]any
	// perType plants one bug per receiver type, for a tool that reports a
	// type or a field once.
	perType bool
	// fresh leaves out functions that the tool reports already, when that says
	// nothing about the bug.
	fresh bool
	// find returns the first place in a function for such a bug, or nil.
	find func(f *function) *plant
}

// function is a declared function with what the kinds ask about it.
type function struct {
	pkg  *packages.Package
	decl *ast.FuncDecl
	src  []byte
	// sources are the files of the package.
	sources map[string][]byte
}

func (f *function) offset(p token.Pos) int { return f.pkg.Fset.Position(p).Offset }

func (f *function) text(n ast.Node) string {
	return string(f.src[f.offset(n.Pos()):f.offset(n.End())])
}

// replace returns the plant that puts text in the place of from to to.
func (f *function) replace(from, to token.Pos, text string) *plant {
	start, end := f.offset(from), f.offset(to)
	text += strings.Repeat("\n", bytes.Count(f.src[start:end], []byte("\n"))-strings.Count(text, "\n"))
	return &plant{
		file: f.pkg.Fset.Position(from).Filename, start: start, end: end, text: text,
		first: f.pkg.Fset.Position(f.decl.Pos()).Line, last: f.pkg.Fset.Position(f.decl.End()).Line,
	}
}

// receiver returns the name of the receiver's type, or "".
func (f *function) receiver() string {
	if f.decl.Recv == nil {
		return ""
	}
	t := f.decl.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	return f.text(t)
}

func (f *function) remove(n ast.Node) *plant { return f.replace(n.Pos(), n.End(), "") }

// walk calls visit for each node of the body with the nodes around it, until
// visit returns a plant. It leaves out nested function literals unless asked.
func (f *function) walk(literals bool, visit func(n ast.Node, parents []ast.Node) *plant) *plant {
	var found *plant
	var stack []ast.Node
	ast.Inspect(f.decl.Body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if _, lit := n.(*ast.FuncLit); found != nil || lit && !literals {
			return false
		}
		if found = visit(n, stack); found != nil {
			return false
		}
		stack = append(stack, n)
		return true
	})
	return found
}

// method returns the receiver and name of a call x.name(...).
func method(n ast.Node) (ast.Expr, string) {
	if s, ok := n.(*ast.ExprStmt); ok {
		n = s.X
	}
	if call, ok := n.(*ast.CallExpr); ok {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			return sel.X, sel.Sel.Name
		}
	}
	return nil, ""
}

func (f *function) uses(obj types.Object, after token.Pos) bool {
	used := false
	ast.Inspect(f.decl.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Pos() > after && f.pkg.TypesInfo.Uses[id] == obj {
			used = true
		}
		return !used
	})
	return used
}

// count returns how often text is in the package.
func (f *function) count(text string) int {
	n := 0
	for _, src := range f.sources {
		n += bytes.Count(src, []byte(text))
	}
	return n
}

func isError(t types.Type) bool {
	return t != nil && types.Identical(t, types.Universe.Lookup("error").Type())
}

func isNilCheck(s ast.Stmt) *ast.IfStmt {
	check, ok := s.(*ast.IfStmt)
	if !ok || check.Else != nil {
		return nil
	}
	cond, ok := check.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ {
		return nil
	}
	if id, ok := cond.Y.(*ast.Ident); !ok || id.Name != "nil" {
		return nil
	}
	return check
}

// unlockDefer finds defer x.Unlock() directly after x.Lock().
func (f *function) unlockDefer(visit func(lock, unlock ast.Stmt, mutex, method string) *plant) *plant {
	return f.walk(false, func(n ast.Node, _ []ast.Node) *plant {
		block, ok := n.(*ast.BlockStmt)
		if !ok {
			return nil
		}
		for i, s := range block.List[:max(len(block.List)-1, 0)] {
			x, lock := method(s)
			next, ok := block.List[i+1].(*ast.DeferStmt)
			if !ok || lock != "Lock" && lock != "RLock" {
				continue
			}
			y, unlock := method(next.Call)
			if y == nil || f.text(x) != f.text(y) || unlock != strings.Replace(lock, "Lock", "Unlock", 1) {
				continue
			}
			if p := visit(s, next, f.text(x), lock); p != nil {
				return p
			}
		}
		return nil
	})
}

// dropCheck finds if err := f(); err != nil { ... } for an f that returns only
// an error, and puts prefix and the call in its place.
func dropCheck(prefix string) func(*function) *plant {
	return func(f *function) *plant {
		return f.walk(false, func(n ast.Node, _ []ast.Node) *plant {
			s, ok := n.(ast.Stmt)
			if !ok {
				return nil
			}
			check := isNilCheck(s)
			if check == nil {
				return nil
			}
			init, ok := check.Init.(*ast.AssignStmt)
			if !ok || init.Tok != token.DEFINE || len(init.Lhs) != 1 {
				return nil
			}
			call, ok := init.Rhs[0].(*ast.CallExpr)
			if !ok || !isError(f.pkg.TypesInfo.TypeOf(call)) {
				return nil
			}
			return f.replace(check.Pos(), check.End(), prefix+f.text(call))
		})
	}
}

// acquire returns the variable and the called function of x, err := f().
func (f *function) acquire(s ast.Stmt) (types.Object, *ast.CallExpr, *ast.AssignStmt) {
	a, ok := s.(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 2 || len(a.Rhs) != 1 {
		return nil, nil, nil
	}
	x, _ := a.Lhs[0].(*ast.Ident)
	err, _ := a.Lhs[1].(*ast.Ident)
	call, _ := a.Rhs[0].(*ast.CallExpr)
	if x == nil || err == nil || call == nil || err.Name == "_" || !isError(f.pkg.TypesInfo.TypeOf(err)) {
		return nil, nil, nil
	}
	return f.pkg.TypesInfo.Defs[x], call, a
}

var kinds = []kind{
	{name: "deferred unlock removed", tool: "find_lock_violation", find: func(f *function) *plant {
		return f.unlockDefer(func(_, unlock ast.Stmt, _, _ string) *plant { return f.remove(unlock) })
	}},
	{name: "unlock before a return removed", tool: "find_lock_violation", find: func(f *function) *plant {
		return f.walk(false, func(n ast.Node, parents []ast.Node) *plant {
			block, ok := n.(*ast.BlockStmt)
			if !ok || len(parents) == 0 || len(block.List) < 2 {
				return nil
			}
			if _, ok := parents[len(parents)-1].(*ast.IfStmt); !ok {
				return nil
			}
			s := block.List[len(block.List)-2]
			_, name := method(s)
			if _, ok := block.List[len(block.List)-1].(*ast.ReturnStmt); ok && (name == "Unlock" || name == "RUnlock") {
				return f.remove(s)
			}
			return nil
		})
	}},
	{name: "only unlock of a mutex removed", tool: "check_paired_calls", args: map[string]any{"first_pattern": "$x.Lock()", "second_pattern": "$x.Unlock()"}, perType: true, find: func(f *function) *plant {
		return f.unlockDefer(func(_, unlock ast.Stmt, mutex, lock string) *plant {
			field := mutex[strings.LastIndex(mutex, ".")+1:]
			if lock != "Lock" || f.receiver() == "" || field == mutex || f.count("."+field+".Unlock()") != 1 {
				return nil
			}
			return f.remove(unlock)
		})
	}},
	{name: "deferred unlock removed", tool: "check_path_property", args: map[string]any{"from_pattern": "$x.Lock()", "property": "always_after", "target_pattern": "$x.Unlock()"}, find: func(f *function) *plant {
		return f.unlockDefer(func(_, unlock ast.Stmt, _, lock string) *plant {
			if lock != "Lock" {
				return nil
			}
			return f.remove(unlock)
		})
	}},
	{name: "request path passed to a function", tool: "find_taint_flow", fresh: true, find: func(f *function) *plant {
		request := ""
		for _, field := range f.decl.Type.Params.List {
			if t := f.pkg.TypesInfo.TypeOf(field.Type); t != nil && t.String() == "*net/http.Request" && len(field.Names) > 0 && field.Names[0].Name != "_" {
				request = field.Names[0].Name
			}
		}
		if request == "" {
			return nil
		}
		return f.walk(false, func(n ast.Node, _ []ast.Node) *plant {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return nil
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return nil
			}
			fn, ok := f.pkg.TypesInfo.Uses[sel.Sel].(*types.Func)
			if !ok || fn.Pkg() == nil || fn.Signature().Recv() != nil {
				return nil
			}
			for _, arg := range call.Args {
				if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					p := f.replace(lit.Pos(), lit.End(), request+".URL.Path")
					p.args = map[string]any{"source_type": "*net/http.Request", "sink_function": fn.Pkg().Path() + "." + fn.Name()}
					return p
				}
			}
			return nil
		})
	}},
	{name: "deferred Close removed", tool: "find_resource_leak", find: func(f *function) *plant {
		return f.walk(false, func(n ast.Node, _ []ast.Node) *plant {
			block, ok := n.(*ast.BlockStmt)
			if !ok {
				return nil
			}
			for i, s := range block.List {
				x, call, _ := f.acquire(s)
				if x == nil {
					continue
				}
				for _, later := range block.List[i+1:] {
					d, ok := later.(*ast.DeferStmt)
					if !ok {
						continue
					}
					recv, name := method(d.Call)
					if id, ok := recv.(*ast.Ident); ok && name == "Close" && f.pkg.TypesInfo.Uses[id] == x {
						p := f.remove(d)
						p.args = map[string]any{"acquire_pattern": fmt.Sprintf("$x, $err := %s($args...)", f.text(call.Fun))}
						return p
					}
				}
			}
			return nil
		})
	}},
	{name: "error check removed", tool: "find_unchecked_error", find: dropCheck("")},
	{name: "error check replaced by _ =", tool: "find_error_swallow", find: dropCheck("_ = ")},
	{name: "error check before use removed", tool: "find_nil_deref", find: func(f *function) *plant {
		return f.walk(false, func(n ast.Node, _ []ast.Node) *plant {
			block, ok := n.(*ast.BlockStmt)
			if !ok {
				return nil
			}
			for i, s := range block.List[:max(len(block.List)-2, 0)] {
				x, _, a := f.acquire(s)
				check := isNilCheck(block.List[i+1])
				if x == nil || check == nil || check.Init != nil || f.text(check.Cond.(*ast.BinaryExpr).X) != f.text(a.Lhs[1]) {
					continue
				}
				if _, ok := x.Type().Underlying().(*types.Pointer); !ok {
					continue
				}
				// a field of x is read in the next statement
				read := false
				ast.Inspect(block.List[i+2], func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok {
						id, ok := sel.X.(*ast.Ident)
						s := f.pkg.TypesInfo.Selections[sel]
						read = read || ok && s != nil && s.Kind() == types.FieldVal && f.pkg.TypesInfo.Uses[id] == x
					}
					return !read
				})
				if read {
					return f.replace(check.Pos(), check.End(), "_ = "+f.text(a.Lhs[1]))
				}
			}
			return nil
		})
	}},
	{name: "way out of a loop removed", tool: "find_goroutine_leak", find: func(f *function) *plant {
		return f.walk(true, func(n ast.Node, parents []ast.Node) *plant {
			clause, ok := n.(*ast.CommClause)
			if !ok || len(clause.Body) == 0 {
				return nil
			}
			if _, ok := clause.Body[len(clause.Body)-1].(*ast.ReturnStmt); !ok {
				return nil
			}
			var loop *ast.ForStmt
			inGo := false
			for _, p := range parents {
				switch p := p.(type) {
				case *ast.GoStmt:
					inGo = true
				case *ast.ForStmt:
					loop = p
				}
			}
			if !inGo || loop == nil || loop.Cond != nil {
				return nil
			}
			outs := 0
			ast.Inspect(loop, func(n ast.Node) bool {
				switch n.(type) {
				case *ast.ReturnStmt, *ast.BranchStmt:
					outs++
				}
				return true
			})
			if outs != 1 {
				return nil
			}
			return f.remove(clause)
		})
	}},
	{name: "endless goroutine added", tool: "find_goroutine_leak", find: func(f *function) *plant {
		return f.replace(f.decl.Body.Lbrace+1, f.decl.Body.Lbrace+1, " go func() { for { println() } }();")
	}},
	{name: "string parameter added to a query", tool: "find_sql_injection", find: func(f *function) *plant {
		param := ""
		for _, field := range f.decl.Type.Params.List {
			for _, name := range field.Names {
				if t := f.pkg.TypesInfo.TypeOf(field.Type); t != nil && t.String() == "string" && name.Name != "_" {
					param = name.Name
				}
			}
		}
		if param == "" {
			return nil
		}
		return f.walk(false, func(n ast.Node, _ []ast.Node) *plant {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return nil
			}
			if _, name := method(call); !slices.Contains([]string{"Query", "QueryRow", "Exec", "QueryContext", "QueryRowContext", "ExecContext"}, name) {
				return nil
			}
			for _, arg := range call.Args[:min(2, len(call.Args))] {
				if t := f.pkg.TypesInfo.TypeOf(arg); t != nil && t.Underlying() == types.Typ[types.String] {
					return f.replace(arg.End(), arg.End(), " + "+param)
				}
			}
			return nil
		})
	}},
	{name: "variable also written in a goroutine", tool: "find_race_condition", find: func(f *function) *plant {
		for _, s := range f.decl.Body.List {
			a, ok := s.(*ast.AssignStmt)
			if !ok || a.Tok != token.DEFINE {
				continue
			}
			id, ok := a.Lhs[0].(*ast.Ident)
			if obj := f.pkg.TypesInfo.Defs[id]; ok && obj != nil && f.uses(obj, a.End()) {
				return f.replace(a.End(), a.End(), fmt.Sprintf("; go func() { %s = *new(%s) }()", id.Name, types.TypeString(obj.Type(), types.RelativeTo(f.pkg.Types))))
			}
		}
		return nil
	}},
	{name: "lock of a getter removed", tool: "find_unlocked_field", perType: true, find: func(f *function) *plant {
		if f.decl.Recv == nil || !f.decl.Name.IsExported() || len(f.decl.Recv.List[0].Names) == 0 {
			return nil
		}
		recv := f.pkg.TypesInfo.Defs[f.decl.Recv.List[0].Names[0]]
		return f.unlockDefer(func(lock, unlock ast.Stmt, mutex, _ string) *plant {
			if !f.onlyReads(recv) {
				return nil
			}
			return f.replace(lock.Pos(), unlock.End(), "")
		})
	}},
	{name: "ctx replaced by context.Background()", tool: "find_context_misuse", find: func(f *function) *plant {
		return f.walk(false, func(n ast.Node, _ []ast.Node) *plant {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return nil
			}
			id, ok := call.Args[0].(*ast.Ident)
			if !ok {
				return nil
			}
			obj := f.pkg.TypesInfo.Uses[id]
			if obj == nil || obj.Type().String() != "context.Context" || obj.Parent() != f.pkg.TypesInfo.Scopes[f.decl.Type] {
				return nil
			}
			return f.replace(id.Pos(), id.End(), "context.Background()")
		})
	}},
	{name: "append in a loop moved to a goroutine", tool: "find_slice_append_race", find: func(f *function) *plant {
		return f.walk(false, func(n ast.Node, parents []ast.Node) *plant {
			a, ok := n.(*ast.AssignStmt)
			if !ok || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || !inLoop(parents) {
				return nil
			}
			id, ok := a.Lhs[0].(*ast.Ident)
			call, isCall := a.Rhs[0].(*ast.CallExpr)
			if !ok || !isCall || len(call.Args) < 2 || f.text(call.Fun) != "append" || f.text(call.Args[0]) != id.Name {
				return nil
			}
			return f.replace(a.Pos(), a.End(), "go func() { "+f.text(a)+" }()")
		})
	}},
	{name: "call in a loop deferred", tool: "find_defer_in_loop", find: func(f *function) *plant {
		return f.walk(false, func(n ast.Node, parents []ast.Node) *plant {
			s, ok := n.(*ast.ExprStmt)
			if !ok {
				return nil
			}
			if _, name := method(s); (name == "Close" || name == "Unlock" || name == "RUnlock" || name == "Stop") && inLoop(parents) {
				return f.replace(s.Pos(), s.Pos(), "defer ")
			}
			return nil
		})
	}},
}

func inLoop(parents []ast.Node) bool {
	return slices.ContainsFunc(parents, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			return true
		}
		return false
	})
}

// onlyReads reports whether the method reads a field of recv that another
// method assigns, and assigns none itself.
func (f *function) onlyReads(recv types.Object) bool {
	field := func(e ast.Expr) types.Object {
		if sel, ok := e.(*ast.SelectorExpr); ok {
			if s := f.pkg.TypesInfo.Selections[sel]; s != nil && s.Kind() == types.FieldVal {
				return s.Obj()
			}
		}
		return nil
	}
	assigned := func(body ast.Node, visit func(types.Object)) {
		ast.Inspect(body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.AssignStmt:
				for _, l := range n.Lhs {
					if o := field(l); o != nil {
						visit(o)
					}
				}
			case *ast.IncDecStmt:
				if o := field(n.X); o != nil {
					visit(o)
				}
			}
			return true
		})
	}
	own := false
	assigned(f.decl.Body, func(types.Object) { own = true })
	if own {
		return false
	}
	read := map[types.Object]bool{}
	ast.Inspect(f.decl.Body, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && f.pkg.TypesInfo.Uses[id] == recv {
				if o := field(sel); o != nil {
					read[o] = true
				}
			}
		}
		return true
	})
	written := false
	for _, file := range f.pkg.Syntax {
		for _, d := range file.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv != nil && fd.Body != nil && fd != f.decl {
				assigned(fd.Body, func(o types.Object) { written = written || read[o] })
			}
		}
	}
	return written
}
