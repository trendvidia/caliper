// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/packages"

	"github.com/trendvidia/caliper/pkg/analysis"
	"github.com/trendvidia/caliper/pkg/analysis/cfg"
)

// UnlockedField finds a struct field that the package guards with the
// struct's mutex when it writes it, and that an exported function reads
// without (#52). It reports a field once, at the first such read, when
//   - a function writes the field with a mutex of the same struct held,
//   - no function writes it without, apart from one that has just made the
//     struct, and
//   - an exported function reads it without.
//
// It is not in [DefaultKinds]: on real code about one field in four it
// reported was a race. The others were mostly used by one goroutine only, or
// read at a moment when nothing writes, which the code does not show.
//
// A value holds what it computed for an engine, so use one per engine.
type UnlockedField struct {
	once  sync.Once
	found map[*ast.FuncDecl][]Finding
}

func (uf *UnlockedField) Name() string { return "unlocked_field" }

func (uf *UnlockedField) Analyze(ctx *TemplateContext) []Finding {
	// A field's uses are all over its package, so the first call does the
	// work for every function.
	uf.once.Do(func() {
		byPkg := make(map[*packages.Package][]*analysis.FuncContext)
		for _, fc := range ctx.Engine.FuncNodes() {
			if fc.Func.Body != nil && fc.Info != nil {
				byPkg[fc.Pkg] = append(byPkg[fc.Pkg], fc)
			}
		}
		uf.found = make(map[*ast.FuncDecl][]Finding)
		for _, funcs := range byPkg {
			u := newFieldUses(ctx.Engine, funcs)
			if len(u.mutexes) == 0 {
				continue
			}
			u.collect()
			u.report(uf.found)
		}
	})
	return uf.found[ctx.Func.Func]
}

// heldSet is the mutexes held for certain at some point.
type heldSet map[lockRef]bool

// fieldUse is one read or write of a field of a struct that has a mutex.
type fieldUse struct {
	fn     *ast.FuncDecl
	pos    token.Pos
	write  bool
	locked bool
	fresh  bool // the struct was made in this function
}

// fieldUses gathers the uses of the guarded fields of one package.
type fieldUses struct {
	engine  *analysis.Engine
	funcs   []*analysis.FuncContext
	info    *types.Info
	helpers *unlockHelpers
	// mutexes holds, for each field of a struct with a mutex, the names of
	// the struct's mutexes; "" is an embedded one, locked as s.Lock(), and
	// ".cond.L" the one of a sync.Cond
	mutexes map[*types.Var][]string
	owner   map[*types.Var]string

	graphs map[*ast.BlockStmt]*cfg.Graph
	// underLock holds the functions that every call in the package makes
	// with the receiver's mutex held
	underLock map[*ast.FuncDecl]bool
	calls     map[*ast.FuncDecl]callSites
	// local holds the function literals kept in a variable that the function
	// does nothing with but call
	local map[*ast.FuncLit]bool
	uses  map[*types.Var][]fieldUse
}

type callSites struct{ held, bare int }

func newFieldUses(engine *analysis.Engine, funcs []*analysis.FuncContext) *fieldUses {
	u := &fieldUses{
		engine: engine, funcs: funcs, info: funcs[0].Info,
		helpers:   newUnlockHelpers(&TemplateContext{Engine: engine, Func: funcs[0], Fset: engine.Fset()}),
		mutexes:   make(map[*types.Var][]string),
		owner:     make(map[*types.Var]string),
		graphs:    make(map[*ast.BlockStmt]*cfg.Graph),
		underLock: make(map[*ast.FuncDecl]bool),
		local:     make(map[*ast.FuncLit]bool),
	}
	scope := funcs[0].Pkg.Types.Scope()
	for _, name := range scope.Names() {
		tn, ok := scope.Lookup(name).(*types.TypeName)
		if !ok {
			continue
		}
		st, ok := tn.Type().Underlying().(*types.Struct)
		if !ok {
			continue
		}
		var mutexes []string
		for f := range st.Fields() {
			lock := "" // what of the field is locked
			switch {
			case isSync(f.Type(), "Mutex", "RWMutex"):
			case isSync(f.Type(), "Cond"):
				lock = ".L"
			default:
				continue
			}
			mutexes = append(mutexes, "."+f.Name()+lock)
			if f.Embedded() {
				mutexes = append(mutexes, lock)
			}
		}
		if len(mutexes) == 0 {
			continue
		}
		for f := range st.Fields() {
			if !isSync(f.Type(), "Mutex", "RWMutex", "Cond") {
				u.mutexes[f] = mutexes
				u.owner[f] = name
			}
		}
	}
	return u
}

// isSync reports whether t is one of the named types of package sync, or a
// pointer to one.
func isSync(t types.Type, names ...string) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	if !ok || n.Obj().Pkg() == nil || n.Obj().Pkg().Path() != "sync" {
		return false
	}
	return slices.Contains(names, n.Obj().Name())
}

// collect fills uses. Which functions run under their caller's lock depends
// on what is held where they are called, in functions that may themselves
// run under a lock, so it goes round until no more are found.
func (u *fieldUses) collect() {
	for {
		u.uses = make(map[*types.Var][]fieldUse)
		u.calls = make(map[*ast.FuncDecl]callSites)
		for _, fc := range u.funcs {
			u.function(fc.Func)
		}
		grew := false
		for fn, c := range u.calls {
			if c.held > 0 && c.bare == 0 && !u.underLock[fn] {
				u.underLock[fn] = true
				grew = true
			}
		}
		if !grew {
			return
		}
	}
}

func (u *fieldUses) function(fn *ast.FuncDecl) {
	held := make(heldSet)
	if fn.Recv != nil && len(fn.Recv.List[0].Names) == 1 {
		recv := u.info.Defs[fn.Recv.List[0].Names[0]]
		if u.underLock[fn] || strings.HasSuffix(fn.Name.Name, "Locked") {
			for _, m := range u.mutexesOf(recv) {
				held[lockRef{recv, m}] = true
			}
		}
	}
	u.onlyCalled(fn.Body)
	u.body(fn, fn.Type, fn.Body, held, freshVars(u.info, fn.Body))
}

// onlyCalled adds to local the function literals of body that are assigned to
// a variable whose every other use is a call, and not one in a go statement.
func (u *fieldUses) onlyCalled(body *ast.BlockStmt) {
	lits := make(map[types.Object][]*ast.FuncLit)
	accounted := make(map[*ast.Ident]bool) // assigned to, or called
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if len(n.Lhs) != len(n.Rhs) {
				return true
			}
			for i, r := range n.Rhs {
				id, isIdent := n.Lhs[i].(*ast.Ident)
				lit, isLit := r.(*ast.FuncLit)
				if isIdent && isLit {
					v := u.info.ObjectOf(id)
					lits[v] = append(lits[v], lit)
					accounted[id] = true
				}
			}
		case *ast.GoStmt:
			if id, ok := n.Call.Fun.(*ast.Ident); ok {
				lits[u.info.Uses[id]] = append(lits[u.info.Uses[id]], nil)
			}
		case *ast.CallExpr:
			if id, ok := n.Fun.(*ast.Ident); ok {
				accounted[id] = true
			}
		}
		return true
	})
	escapes := make(map[types.Object]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && !accounted[id] {
			escapes[u.info.Uses[id]] = true
		}
		return true
	})
	for v, ls := range lits {
		// a variable from outside the body can be called from outside it
		if v == nil || escapes[v] || v.Pos() < body.Pos() || v.Pos() >= body.End() || slices.Contains(ls, nil) {
			continue
		}
		for _, l := range ls {
			u.local[l] = true
		}
	}
}

// mutexesOf returns the names of the mutexes in the struct v is or points to.
func (u *fieldUses) mutexesOf(v types.Object) []string {
	if v == nil {
		return nil
	}
	t := v.Type()
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	if st, ok := t.Underlying().(*types.Struct); ok {
		for f := range st.Fields() {
			if m := u.mutexes[f.Origin()]; m != nil {
				return m
			}
		}
	}
	return nil
}

// body records the uses in one function or function literal, entered with
// the mutexes of entry held.
func (u *fieldUses) body(fn *ast.FuncDecl, typ *ast.FuncType, body *ast.BlockStmt, entry heldSet, fresh map[types.Object]bool) {
	g := u.graphs[body]
	if g == nil {
		g = cfg.Build(u.engine.Fset(), &ast.FuncDecl{Name: fn.Name, Type: typ, Body: body}, u.info)
		u.graphs[body] = g
	}
	// What is held for certain when a block starts is what every way into it
	// has in common.
	in := map[*cfg.Block]heldSet{g.Entry: entry}
	work := []*cfg.Block{g.Entry}
	for len(work) > 0 {
		b := work[0]
		work = work[1:]
		held := maps.Clone(in[b])
		for _, n := range b.Nodes {
			u.step(n, held)
		}
		for _, succ := range b.Succs {
			old, seen := in[succ]
			next := maps.Clone(held)
			if seen {
				maps.DeleteFunc(next, func(r lockRef, _ bool) bool { return !old[r] })
				if len(next) == len(old) {
					continue
				}
			}
			in[succ] = next
			work = append(work, succ)
		}
	}
	for _, b := range g.Blocks {
		if b.Kind == cfg.BlockDefer || in[b] == nil {
			continue
		}
		held := maps.Clone(in[b])
		for _, n := range b.Nodes {
			u.record(fn, n, held, fresh)
			u.step(n, held)
		}
	}
}

// step changes held by what n does.
func (u *fieldUses) step(n ast.Node, held heldSet) {
	if _, deferred := n.(*ast.DeferStmt); deferred {
		return
	}
	if l, ok := lockCallOf(u.info, n); ok {
		if l.unlocks() {
			delete(held, l.ref)
		} else {
			held[l.ref] = true
		}
		return
	}
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit, *ast.GoStmt:
			return false
		case *ast.AssignStmt:
			for _, l := range n.Lhs {
				if id, ok := l.(*ast.Ident); ok && n.Tok == token.ASSIGN {
					maps.DeleteFunc(held, func(r lockRef, _ bool) bool { return r.base == u.info.Uses[id] })
				}
			}
		case *ast.CallExpr:
			for r := range held {
				if u.helpers.releases(n, r, "Unlock") || u.helpers.releases(n, r, "RUnlock") {
					delete(held, r)
				}
			}
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if sel.Sel.Name == "TryLock" || sel.Sel.Name == "TryRLock" {
				// taken to have worked: the code after a failure seldom goes on
				if r, ok := lockRefOf(u.info, sel.X); ok {
					held[r] = true
				}
			}
			if name, ok := u.takes(n); ok {
				if r, ok := lockRefOf(u.info, sel.X); ok {
					held[lockRef{r.base, r.path + name}] = true
				}
			}
		}
		return true
	})
}

// takes returns the mutex of its receiver that the called method locks and
// leaves locked.
func (u *fieldUses) takes(call *ast.CallExpr) (string, bool) {
	decl := u.helpers.declOf(call)
	if decl == nil || decl.Recv == nil || len(decl.Recv.List[0].Names) != 1 {
		return "", false
	}
	recv := u.info.Defs[decl.Recv.List[0].Names[0]]
	name, locks := "", false
	if contains(decl.Body, func(n ast.Node) bool {
		l, ok := lockCallOf(u.info, n)
		if ok && !l.unlocks() && l.ref.base == recv {
			name, locks = l.ref.path, true
		}
		return ok && l.unlocks() && l.ref.base == recv
	}) {
		return "", false
	}
	return name, locks
}

// record adds the uses in n, and the calls to functions of the package, with
// held as it is before n.
func (u *fieldUses) record(fn *ast.FuncDecl, root ast.Node, held heldSet, fresh map[types.Object]bool) {
	writes := make(map[*ast.SelectorExpr]bool)
	skip := make(map[*ast.SelectorExpr]bool)
	passed := make(map[*ast.FuncLit]bool)
	called := make(map[ast.Expr]bool)
	ast.Inspect(root, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.GoStmt:
			// its arguments are evaluated here, the call is made elsewhere
			if lit, ok := n.Call.Fun.(*ast.FuncLit); ok {
				u.body(fn, lit.Type, lit.Body, heldSet{}, fresh)
			} else if d := u.helpers.declOf(n.Call); d != nil {
				c := u.calls[d]
				c.bare++
				u.calls[d] = c
			}
			for _, a := range n.Call.Args {
				u.record(fn, a, held, fresh)
			}
			return false
		case *ast.FuncLit:
			in := heldSet{}
			if passed[n] || u.local[n] {
				// sort.Slice(c.items, func…) runs it now, and a local
				// function runs under the lock its maker holds
				in = maps.Clone(held)
			}
			u.body(fn, n.Type, n.Body, in, fresh)
			return false
		case *ast.AssignStmt:
			if n.Tok != token.DEFINE {
				for _, l := range n.Lhs {
					u.markWrite(l, writes)
				}
			}
		case *ast.IncDecStmt:
			u.markWrite(n.X, writes)
		case *ast.UnaryExpr:
			if sel, ok := ast.Unparen(n.X).(*ast.SelectorExpr); ok && n.Op == token.AND {
				skip[sel] = true // what is done through the address is unknown
			}
		case *ast.CallExpr:
			called[ast.Unparen(n.Fun)] = true
			if lit, ok := ast.Unparen(n.Fun).(*ast.FuncLit); ok {
				passed[lit] = true
			}
			for _, a := range n.Args {
				if lit, ok := a.(*ast.FuncLit); ok {
					passed[lit] = true
				}
			}
			if id, ok := n.Fun.(*ast.Ident); ok && len(n.Args) > 0 && (id.Name == "delete" || id.Name == "clear") {
				if _, ok := u.info.Uses[id].(*types.Builtin); ok {
					u.markWrite(n.Args[0], writes)
				}
			}
			u.recordCall(n, held)
		case *ast.SelectorExpr:
			if f, ok := u.info.Uses[n.Sel].(*types.Func); ok && !called[n] {
				// a method value may be called from anywhere
				if d := u.helpers.decls[f.Origin()]; d != nil {
					c := u.calls[d]
					c.bare++
					u.calls[d] = c
				}
			}
			if !skip[n] {
				u.recordField(fn, n, writes[n], held, fresh)
			}
		}
		return true
	})
}

func (u *fieldUses) recordCall(call *ast.CallExpr, held heldSet) {
	d := u.helpers.declOf(call)
	if d == nil || d.Recv == nil {
		return
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return
	}
	c := u.calls[d]
	if x, ok := lockRefOf(u.info, sel.X); ok && u.holdsOne(x, u.mutexesOf(u.receiver(d)), held) {
		c.held++
	} else {
		c.bare++
	}
	u.calls[d] = c
}

func (u *fieldUses) receiver(d *ast.FuncDecl) types.Object {
	if names := d.Recv.List[0].Names; len(names) == 1 {
		return u.info.Defs[names[0]]
	}
	return nil
}

func (u *fieldUses) holdsOne(x lockRef, mutexes []string, held heldSet) bool {
	for _, m := range mutexes {
		if held[lockRef{x.base, x.path + m}] {
			return true
		}
	}
	return false
}

func (u *fieldUses) recordField(fn *ast.FuncDecl, sel *ast.SelectorExpr, write bool, held heldSet, fresh map[types.Object]bool) {
	s := u.info.Selections[sel]
	if s == nil || s.Kind() != types.FieldVal {
		return
	}
	field := s.Obj().(*types.Var).Origin()
	mutexes := u.mutexes[field]
	if mutexes == nil {
		return
	}
	use := fieldUse{fn: fn, pos: sel.Sel.Pos(), write: write}
	// A struct reached some other way than by a name, as in get().n, can't
	// be matched to a mutex, and so says nothing either way.
	x, ok := lockRefOf(u.info, sel.X)
	if !ok {
		return
	}
	use.locked = u.holdsOne(x, mutexes, held)
	use.fresh = fresh[x.base]
	u.uses[field] = append(u.uses[field], use)
}

// markWrite marks the field that an assignment to e changes: the one named,
// one it is a part of, or a map or array it is an element of.
func (u *fieldUses) markWrite(e ast.Expr, writes map[*ast.SelectorExpr]bool) {
	switch e := ast.Unparen(e).(type) {
	case *ast.SelectorExpr:
		writes[e] = true
		if t := u.info.TypeOf(e.X); t != nil {
			if _, pointer := t.Underlying().(*types.Pointer); !pointer {
				u.markWrite(e.X, writes)
			}
		}
	case *ast.IndexExpr:
		if t := u.info.TypeOf(e.X); t != nil {
			switch t.Underlying().(type) {
			case *types.Map, *types.Array:
				u.markWrite(e.X, writes)
			}
		}
	}
}

// freshVars returns the variables of body that start as a struct made there,
// which no other goroutine has yet: a literal, new(T), a var, or the result
// of a function named new or New something.
func freshVars(info *types.Info, body *ast.BlockStmt) map[types.Object]bool {
	fresh := make(map[types.Object]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if n.Tok != token.DEFINE || len(n.Lhs) != len(n.Rhs) {
				return true
			}
			for i, r := range n.Rhs {
				if addr, ok := r.(*ast.UnaryExpr); ok && addr.Op == token.AND {
					r = addr.X
				}
				made := false
				switch r := r.(type) {
				case *ast.CompositeLit:
					made = true
				case *ast.CallExpr:
					id, ok := r.Fun.(*ast.Ident)
					made = ok && strings.HasPrefix(strings.ToLower(id.Name), "new")
				}
				if id, ok := n.Lhs[i].(*ast.Ident); ok && made {
					fresh[info.Defs[id]] = true
				}
			}
		case *ast.ValueSpec:
			for _, id := range n.Names {
				if len(n.Values) == 0 {
					fresh[info.Defs[id]] = true
				}
			}
		}
		return true
	})
	delete(fresh, nil)
	return fresh
}

// before orders positions by file name first. The files of a package are parsed
// at the same time, so which has the lower token.Pos changes from run to run.
func (u *fieldUses) before(a, b token.Pos) bool {
	x, y := u.engine.Fset().Position(a), u.engine.Fset().Position(b)
	if x.Filename != y.Filename {
		return x.Filename < y.Filename
	}
	return a < b
}

func (u *fieldUses) report(found map[*ast.FuncDecl][]Finding) {
	for field, uses := range u.uses {
		var write, read *fieldUse
		reads, bareWrite := 0, false
		for i := range uses {
			use := &uses[i]
			switch {
			case use.fresh:
			case use.write && !use.locked:
				bareWrite = true
			case use.write:
				if write == nil || u.before(use.pos, write.pos) {
					write = use
				}
			case !use.locked && use.fn.Name.IsExported():
				reads++
				if read == nil || u.before(use.pos, read.pos) {
					read = use
				}
			}
		}
		if write == nil || read == nil || bareWrite {
			continue
		}
		w := u.engine.LocationOf(write.pos)
		name := u.owner[field] + "." + field.Name()
		more := ""
		if reads > 1 {
			more = fmt.Sprintf(" (and %d more)", reads-1)
		}
		found[read.fn] = append(found[read.fn], Finding{
			Kind:     "unlocked_field",
			Severity: "warning",
			Message: fmt.Sprintf("%s is read without the lock in %s%s, and written with it at %s:%d",
				name, read.fn.Name.Name, more, w.File[strings.LastIndexByte(w.File, '/')+1:], w.Line),
			Location:    u.engine.LocationOf(read.pos),
			Explanation: "Every write to this field holds a mutex of the same struct, so the read is a data race if the two can run at the same time.",
			Suggestion:  "Hold the mutex for the read. If the two can never overlap, say why in a comment and add //caliper:ignore unlocked_field",
		})
	}
}
