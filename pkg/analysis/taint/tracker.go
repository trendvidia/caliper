// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package taint

import (
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/trendvidia/caliper/pkg/analysis"
)

// --------------------------------------------------------------------------
// Configuration types
// --------------------------------------------------------------------------

// Source defines where tainted data enters.
type Source struct {
	Package string // e.g., "net/http"
	Type    string // e.g., "*Request" or "Request"
	Field   string // optional — empty means the whole type is tainted
}

// Sink defines where tainted data must not reach without sanitization. See
// isNamed for what a name matches.
type Sink struct {
	Package  string // e.g., "database/sql", or with a type, "net/http.Client"
	Function string // e.g., "Query", "Exec"
	ArgIndex int    // which argument is sensitive (0-based), -1 = any
}

// Sanitizer defines a function that cleanses tainted data.
type Sanitizer struct {
	Package  string // e.g., "html/template"
	Function string // e.g., "HTMLEscapeString"
}

// TaintConfig describes a complete taint analysis.
type TaintConfig struct {
	Sources    []Source
	Sinks      []Sink
	Sanitizers []Sanitizer
}

// --------------------------------------------------------------------------
// Result types
// --------------------------------------------------------------------------

// TaintFlow describes one path from source to sink.
type TaintFlow struct {
	Source    analysis.FileLocation
	Sink      analysis.FileLocation
	Path      []TaintStep
	Sanitized bool // always false: a sanitized value is not followed
}

// TaintStep is one hop in a taint flow.
type TaintStep struct {
	Location    analysis.FileLocation
	Kind        string // "parameter", "call_arg", "return", "assign", "phi", "field", "unop", "extract", "slice"
	Description string
}

// --------------------------------------------------------------------------
// Tracker
// --------------------------------------------------------------------------

// Tracker performs inter-procedural taint analysis using SSA and the
// call graph.
type Tracker struct {
	config TaintConfig
	engine *analysis.Engine
	ipc    *analysis.InterProceduralContext

	// own holds the paths of the packages analyzed, without dependencies.
	own map[string]bool
}

// NewTracker creates a taint tracker.
func NewTracker(engine *analysis.Engine, ipc *analysis.InterProceduralContext, config TaintConfig) *Tracker {
	own := make(map[string]bool)
	for _, p := range engine.Packages() {
		own[p.PkgPath] = true
	}
	return &Tracker{
		own:    own,
		config: config,
		engine: engine,
		ipc:    ipc,
	}
}

// --------------------------------------------------------------------------
// Internal state
// --------------------------------------------------------------------------

// maxDepth bounds the inter-procedural call depth to keep analysis finite.
const maxDepth = 10

// taintedKey uniquely identifies a (function, parameter-index) pair to
// prevent re-analysis of the same configuration.
type taintedKey struct {
	fn       *ssa.Function
	paramIdx int
}

// frame is the analysis of one function from one tainted value.
type frame struct {
	// followed records the values already followed. Values form cycles: a
	// store is a referrer of the address it stores to, and a loop leads a phi
	// back to itself. Each frame has its own, because two sources, or two
	// parameters, can meet in one value.
	followed map[ssa.Value]bool

	// returns holds, for each result of the function that the value reaches,
	// the steps to it from the start of the frame.
	returns map[int][]TaintStep

	// base is the length of the path at the start of the frame.
	base int
}

// taintState tracks propagation state during analysis.
type taintState struct {
	// frames holds the function/parameter pairs already analyzed. What a
	// parameter does in a function does not depend on the caller, so it is
	// analyzed once.
	frames map[taintedKey]*frame

	// flows accumulates discovered taint flows.
	flows []TaintFlow
}

func newTaintState() *taintState {
	return &taintState{frames: make(map[taintedKey]*frame)}
}

// enter starts the analysis of a function from val, which path leads to.
func (t *Tracker) enter(val ssa.Value, path []TaintStep, state *taintState, depth int) *frame {
	fr := &frame{followed: make(map[ssa.Value]bool), returns: make(map[int][]TaintStep), base: len(path)}
	t.propagate(val, path, state, fr, depth)
	return fr
}

// --------------------------------------------------------------------------
// Public API
// --------------------------------------------------------------------------

// Analyze runs the taint analysis and returns all unsanitized
// source-to-sink flows.
func (t *Tracker) Analyze() []TaintFlow {
	state := newTaintState()

	// Walk the functions of the packages analyzed looking for source entry
	// points. What a dependency does with a source of its own (net/http has
	// many a *Request) is not about this code.
	//
	// They are walked by name: a function is visited once, so which flow reaches it first decides what
	// is reported.
	byName := make(map[string][]*ssa.Function)
	for fn := range t.ipc.AllFunctions() {
		if fn.Signature != nil && t.own[funcPkgPath(fn)] {
			byName[fn.String()] = append(byName[fn.String()], fn)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		for _, fn := range byName[name] {
			t.findSourcesInFunction(fn, state)
		}
	}

	return state.flows
}

// --------------------------------------------------------------------------
// Source identification
// --------------------------------------------------------------------------

// findSourcesInFunction checks each parameter and instruction in fn for
// taint sources.
func (t *Tracker) findSourcesInFunction(fn *ssa.Function, state *taintState) {
	params := fn.Params
	for i, param := range params {
		if t.isSourceType(param.Type()) {
			key := taintedKey{fn: fn, paramIdx: i}
			if state.frames[key] != nil {
				continue
			}

			srcLoc := t.locationOf(param.Pos())
			path := []TaintStep{{
				Location:    srcLoc,
				Kind:        "parameter",
				Description: fmt.Sprintf("parameter %q of type %s", param.Name(), param.Type()),
			}}
			state.frames[key] = &frame{} // for a recursive call
			state.frames[key] = t.enter(param, path, state, 0)
		}
	}

	// Also check for field accesses on source types within the function body.
	if fn.Blocks == nil {
		return
	}
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			fa, ok := instr.(*ssa.FieldAddr)
			if !ok {
				continue
			}
			if t.isSourceFieldAccess(fa) {
				srcLoc := t.locationOf(fa.Pos())
				path := []TaintStep{{
					Location:    srcLoc,
					Kind:        "field",
					Description: fmt.Sprintf("field access on source type %s", fa.X.Type()),
				}}
				t.enter(fa, path, state, 0)
			}
		}
	}
}

// isSourceType checks whether typ matches any configured source.
func (t *Tracker) isSourceType(typ types.Type) bool {
	typStr := typ.String()
	for _, src := range t.config.Sources {
		if src.Field != "" {
			// Field-specific sources are checked elsewhere.
			continue
		}
		if t.typeMatchesSource(typStr, src) {
			return true
		}
	}
	return false
}

// typeMatchesSource checks whether a type string matches a source
// definition. It handles both pointer and non-pointer forms.
func (t *Tracker) typeMatchesSource(typStr string, src Source) bool {
	// Build the qualified type name.
	qualified := src.Package + "." + src.Type
	if typStr == qualified {
		return true
	}
	// Also match pointer to the type.
	if typStr == "*"+qualified {
		return true
	}
	// Match if Source.Type already has a * prefix.
	if strings.HasPrefix(src.Type, "*") {
		bare := src.Package + "." + src.Type[1:]
		if typStr == "*"+bare {
			return true
		}
	}
	return false
}

// isSourceFieldAccess checks whether a FieldAddr accesses a field on a
// source type that has a field-specific source configured.
func (t *Tracker) isSourceFieldAccess(fa *ssa.FieldAddr) bool {
	typStr := fa.X.Type().String()
	// Dereference pointer.
	typStr = strings.TrimPrefix(typStr, "*")

	structType, ok := derefToStruct(fa.X.Type())
	if !ok {
		return false
	}

	fieldName := structType.Field(fa.Field).Name()

	for _, src := range t.config.Sources {
		if src.Field == "" {
			continue
		}
		qualified := src.Package + "." + src.Type
		bare := strings.TrimPrefix(typStr, "*")
		if bare == qualified && fieldName == src.Field {
			return true
		}
	}
	return false
}

// derefToStruct unwraps pointers to find a struct type.
func derefToStruct(typ types.Type) (*types.Struct, bool) {
	typ = typ.Underlying()
	if ptr, ok := typ.(*types.Pointer); ok {
		typ = ptr.Elem().Underlying()
	}
	st, ok := typ.(*types.Struct)
	return st, ok
}

// --------------------------------------------------------------------------
// Taint propagation (worklist)
// --------------------------------------------------------------------------

// propagate follows the tainted value forward through its referrers,
// recording sink hits and expanding through call boundaries. It follows a
// value once per frame, by the first path that reaches it.
func (t *Tracker) propagate(val ssa.Value, path []TaintStep, state *taintState, fr *frame, depth int) {
	if depth > maxDepth || fr.followed[val] || passedEverywhere(val.Type()) {
		return
	}
	fr.followed[val] = true

	refs := val.Referrers()
	if refs == nil {
		return
	}

	// to follows the taint to another value of the function.
	to := func(next ssa.Value, pos token.Pos, kind, format string, args ...any) {
		t.propagate(next, extend(path, TaintStep{t.locationOf(pos), kind, fmt.Sprintf(format, args...)}), state, fr, depth)
	}

	for i, instr := range *refs {
		if i > 0 && instr == (*refs)[i-1] {
			continue // listed once for each operand that is val
		}
		switch ref := instr.(type) {
		case ssa.CallInstruction:
			t.handleCall(ref, val, path, state, fr, depth)
		case *ssa.MakeClosure:
			t.handleClosure(ref, val, path, state, depth)
		case *ssa.Return:
			for i, result := range ref.Results {
				if result == val && fr.returns[i] == nil {
					fr.returns[i] = extend(path[fr.base:], TaintStep{t.locationOf(ref.Pos()), "return", "tainted value returned"})
				}
			}
		case *ssa.Store:
			t.followStored(ref.Addr, extend(path, TaintStep{t.locationOf(ref.Pos()), "assign", "tainted value stored to address"}), state, fr, depth)
		case *ssa.MapUpdate:
			if ref.Map != val {
				to(ref.Map, ref.Pos(), "assign", "tainted value stored in a map")
			}
		case *ssa.Send:
			if ref.Chan != val {
				to(ref.Chan, ref.Pos(), "assign", "tainted value sent to a channel")
			}
		case *ssa.Phi:
			to(ref, ref.Pos(), "phi", "taint flows through phi node")
		case *ssa.FieldAddr:
			to(ref, ref.Pos(), "field", "field access index %d", ref.Field)
		case *ssa.Field:
			to(ref, ref.Pos(), "field", "field access index %d", ref.Field)
		case *ssa.UnOp:
			to(ref, ref.Pos(), "unop", "unary operation %s", ref.Op)
		case *ssa.BinOp:
			if carriesTaint(ref.Type()) { // a comparison does not
				to(ref, ref.Pos(), "assign", "taint flows through operator %s", ref.Op)
			}
		case *ssa.Extract:
			to(ref, ref.Pos(), "extract", "extract element %d from tuple", ref.Index)
		case *ssa.Slice:
			if ref.X == val {
				to(ref, ref.Pos(), "slice", "taint flows through slice operation")
			}
		case *ssa.IndexAddr:
			if ref.X == val {
				to(ref, ref.Pos(), "assign", "taint flows through index operation")
			}
		case *ssa.Index:
			if ref.X == val {
				to(ref, ref.Pos(), "assign", "taint flows through index operation")
			}
		case *ssa.Lookup:
			if ref.X == val {
				to(ref, ref.Pos(), "assign", "taint flows through index operation")
			}
		case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType, *ssa.Convert,
			*ssa.MultiConvert, *ssa.SliceToArrayPointer, *ssa.TypeAssert:
			to(ref.(ssa.Value), ref.Pos(), "assign", "taint flows through conversion")
		case *ssa.Range:
			to(ref, ref.Pos(), "assign", "taint flows through range")
		case *ssa.Next:
			to(ref, ref.Pos(), "assign", "taint flows through range")
		}
	}
}

// followStored follows a tainted value that was stored to addr.
func (t *Tracker) followStored(addr ssa.Value, path []TaintStep, state *taintState, fr *frame, depth int) {
	t.propagate(addr, path, state, fr, depth)
	switch addr := addr.(type) {
	case *ssa.IndexAddr:
		// An element taints its array, or slice: the arguments of a variadic
		// call are stored to an array that is then passed.
		t.propagate(addr.X, path, state, fr, depth)
	case *ssa.FieldAddr:
		// A field taints the same field of the same struct, which is read
		// through another address, and not the other fields.
		for _, ref := range *addr.X.Referrers() {
			if same, ok := ref.(*ssa.FieldAddr); ok && same.Field == addr.Field {
				t.propagate(same, path, state, fr, depth)
			}
		}
	}
}

// extend returns path with steps added, without changing path.
func extend(path []TaintStep, steps ...TaintStep) []TaintStep {
	return append(path[:len(path):len(path)], steps...)
}

// --------------------------------------------------------------------------
// Calls
// --------------------------------------------------------------------------

// handleCall records a flow if val is passed to a sink, and otherwise follows
// it into the functions called and out through their results.
//
// Which results are tainted is traced for a function of the packages analyzed.
// For one of a dependency, and for a call whose target is not known, each
// result is assumed to be, if its type can carry taint: what such a function
// does with its arguments (a buffer pool, reflection) is mostly out of reach,
// and a missed flow reads as "safe" (#79). For the same reason it is assumed
// to write them to each local variable whose address it gets, as
// json.Decode(&v) does.
func (t *Tracker) handleCall(instr ssa.CallInstruction, val ssa.Value, path []TaintStep, state *taintState, fr *frame, depth int) {
	cc := instr.Common()
	targets := t.targets(instr)
	if slices.ContainsFunc(targets, t.isSanitizer) {
		return // its result is clean
	}
	loc := t.locationOf(instr.Pos())
	name := callName(cc)

	// The arguments as the parameters of a target count them: a method's
	// receiver is the first, which an interface call keeps apart.
	args := cc.Args
	if cc.IsInvoke() {
		args = append([]ssa.Value{cc.Value}, args...)
	}

	// The value can be more than one argument.
	placeholder := false
	for i, arg := range args {
		if arg != val {
			continue
		}
		for _, fn := range targets {
			if t.isSink(fn, i) {
				step := TaintStep{loc, "call_arg", fmt.Sprintf("tainted value passed as arg %d to sink %s", i, name)}
				state.flows = append(state.flows, TaintFlow{Source: path[0].Location, Sink: loc, Path: extend(path, step)})
				return
			}
			placeholder = placeholder || isPlaceholderArg(fn, i)
		}
	}

	results := cc.Signature().Results()
	traced := len(targets) > 0
	for _, fn := range targets {
		own := fn.Blocks != nil && t.own[funcPkgPath(fn)]
		traced = traced && own
		if fn.Blocks == nil || cc.IsInvoke() && !own {
			continue
		}
		for i, arg := range args {
			if arg != val || i >= len(fn.Params) {
				continue
			}
			param := fn.Params[i]
			into := extend(path,
				TaintStep{loc, "call_arg", fmt.Sprintf("tainted value passed as arg %d to %s", i, fn.Name())},
				TaintStep{t.locationOf(param.Pos()), "parameter", fmt.Sprintf("parameter %q in %s", param.Name(), fn.Name())})
			// A dependency is analyzed too, for a sink inside it.
			inside := t.analyzed(taintedKey{fn, i}, param, into, state, depth)
			for i := 0; own && i < results.Len(); i++ {
				if steps := inside.returns[i]; steps != nil && carriesTaint(results.At(i).Type()) {
					t.followResult(instr, i, extend(into, steps...), state, fr, depth)
				}
			}
		}
	}
	if traced || placeholder { // a row found by a value is not made from it
		return
	}
	through := extend(path, TaintStep{loc, "call_arg", fmt.Sprintf("result of %s, called with a tainted value", name)})
	if _, ok := cc.Value.(*ssa.Builtin); ok { // append, say; its signature has no results
		if call, ok := instr.(*ssa.Call); ok && carriesTaint(call.Type()) {
			t.propagate(call, through, state, fr, depth)
		}
		return
	}
	for i := range results.Len() {
		if carriesTaint(results.At(i).Type()) {
			t.followResult(instr, i, through, state, fr, depth)
		}
	}
	for _, arg := range args {
		if arg == val {
			continue
		}
		for _, local := range localVariables(arg) {
			t.followStored(local, extend(path, TaintStep{loc, "assign", fmt.Sprintf("variable passed to %s with a tainted value", name)}), state, fr, depth)
		}
	}
}

// targets returns the functions a call can reach: the one it names, or for an
// interface that the packages analyzed declare, each implementation, in the
// order of their names. An interface of a dependency (io.Writer, error) fits
// far too many types, and has none here (#81).
func (t *Tracker) targets(instr ssa.CallInstruction) []*ssa.Function {
	cc := instr.Common()
	if fn := cc.StaticCallee(); fn != nil {
		return []*ssa.Function{fn}
	}
	if !cc.IsInvoke() || cc.Method.Pkg() == nil || !t.own[cc.Method.Pkg().Path()] {
		return nil
	}
	node := t.ipc.CallGraph.Nodes[instr.Parent()]
	if node == nil {
		return nil
	}
	var fns []*ssa.Function
	for _, edge := range node.Out {
		if edge.Site == instr {
			fns = append(fns, edge.Callee.Func)
		}
	}
	slices.SortFunc(fns, func(a, b *ssa.Function) int { return strings.Compare(a.String(), b.String()) })
	return fns
}

// localVariables returns the variables of the function, or their fields, whose
// address arg passes: arg itself, or the arguments of a variadic call in it.
// Only these are followed after a library got their address: a logger or an
// http.ResponseWriter that was given a tainted value would taint each later
// use.
func localVariables(arg ssa.Value) []ssa.Value {
	if box, ok := arg.(*ssa.MakeInterface); ok {
		arg = box.X
	}
	switch v := arg.(type) {
	case *ssa.Alloc:
		return []ssa.Value{v}
	case *ssa.FieldAddr:
		if len(localVariables(v.X)) > 0 {
			return []ssa.Value{v}
		}
	case *ssa.Slice:
		array, ok := v.X.(*ssa.Alloc)
		if !ok || array.Comment != "varargs" {
			return nil
		}
		var all []ssa.Value
		for _, ref := range *array.Referrers() {
			if elem, ok := ref.(*ssa.IndexAddr); ok {
				for _, use := range *elem.Referrers() {
					if store, ok := use.(*ssa.Store); ok {
						all = append(all, localVariables(store.Val)...)
					}
				}
			}
		}
		return all
	}
	return nil
}

// followResult follows result i of a call.
func (t *Tracker) followResult(instr ssa.CallInstruction, i int, path []TaintStep, state *taintState, fr *frame, depth int) {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return // go and defer drop the results
	}
	if call.Call.Signature().Results().Len() == 1 {
		t.propagate(call, path, state, fr, depth)
		return
	}
	for _, ref := range *call.Referrers() {
		if ex, ok := ref.(*ssa.Extract); ok && ex.Index == i {
			t.propagate(ex, path, state, fr, depth)
		}
	}
}

// callName names what is called, also when it is an interface's method.
func callName(cc *ssa.CallCommon) string {
	if cc.IsInvoke() {
		return cc.Method.Name()
	}
	return cc.Value.Name()
}

// handleClosure follows a captured variable into the function literal.
func (t *Tracker) handleClosure(mc *ssa.MakeClosure, val ssa.Value, path []TaintStep, state *taintState, depth int) {
	fn, ok := mc.Fn.(*ssa.Function)
	if !ok {
		return
	}
	for i, bound := range mc.Bindings {
		if bound == val {
			free := fn.FreeVars[i]
			into := extend(path, TaintStep{t.locationOf(mc.Pos()), "assign", fmt.Sprintf("tainted variable %q captured by %s", free.Name(), fn.Name())})
			t.analyzed(taintedKey{fn, len(fn.Params) + i}, free, into, state, depth)
		}
	}
}

// analyzed returns the frame for key, whose value is val, and analyzes it
// first if that has not been done. For a recursive call the frame is not
// complete yet.
func (t *Tracker) analyzed(key taintedKey, val ssa.Value, path []TaintStep, state *taintState, depth int) *frame {
	if fr := state.frames[key]; fr != nil {
		return fr
	}
	state.frames[key] = &frame{}
	state.frames[key] = t.enter(val, path, state, depth+1)
	return state.frames[key]
}

// carriesTaint reports whether a value of this type, made from a tainted one,
// can carry what was in it. A number or a bool is not text any more, and nor
// is a fixed number of them: a parsed UUID, a hash.
func carriesTaint(typ types.Type) bool {
	if passedEverywhere(typ) {
		return false
	}
	under := typ.Underlying()
	if array, ok := under.(*types.Array); ok {
		under = array.Elem().Underlying()
	}
	basic, ok := under.(*types.Basic)
	return !ok || basic.Info()&(types.IsBoolean|types.IsNumeric) == 0
}

// passedEverywhere reports whether values of this type are not followed at
// all, because they go into most calls and would taint them.
func passedEverywhere(typ types.Type) bool {
	switch typ.String() {
	case "error", "context.Context":
		return true
	}
	return false
}

// --------------------------------------------------------------------------
// Sink / sanitizer matching
// --------------------------------------------------------------------------

// isSink checks whether fn is a configured sink, and whether its argument
// argIdx is in a sensitive position.
func (t *Tracker) isSink(fn *ssa.Function, argIdx int) bool {
	return slices.ContainsFunc(t.config.Sinks, func(sink Sink) bool {
		if !isNamed(fn, sink.Package, sink.Function) {
			return false
		}
		return sink.ArgIndex == argIdx || sink.ArgIndex == -1 && !isPlaceholderArg(fn, argIdx) && !isDestination(fn, argIdx)
	})
}

// isSanitizer checks whether fn is a configured sanitizer.
func (t *Tracker) isSanitizer(fn *ssa.Function) bool {
	return slices.ContainsFunc(t.config.Sanitizers, func(san Sanitizer) bool {
		return isNamed(fn, san.Package, san.Function)
	})
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

// isNamed reports whether the name pkg.name means fn. pkg is the path of a
// package, or that and a type ("net/http.Client") for a method of the type.
//
// Without a type, the name means the package's function and each method that
// does the same for a configured value, which is one with the same signature:
// net/http.Get is also Client.Get, and not Header.Get. If the package has no
// such function, as with database/sql.Query, it means each method (#82).
func isNamed(fn *ssa.Function, pkg, name string) bool {
	path := funcPkgPath(fn)
	if fn.Name() != name || !strings.HasPrefix(pkg, path) {
		return false
	}
	recv := fn.Signature.Recv()
	if pkg != path {
		return recv != nil && pkg == path+"."+typeName(recv.Type())
	}
	if recv == nil || fn.Object() == nil {
		return true
	}
	function, ok := fn.Object().Pkg().Scope().Lookup(name).(*types.Func)
	return !ok || types.Identical(function.Type(), fn.Object().Type()) // ignores receivers
}

// typeName returns the name of a named type, or of the one typ points to.
func typeName(typ types.Type) string {
	if ptr, ok := types.Unalias(typ).(*types.Pointer); ok {
		typ = ptr.Elem()
	}
	if named, ok := types.Unalias(typ).(*types.Named); ok {
		return named.Obj().Name()
	}
	return ""
}

// isPlaceholderArg reports whether argument argIdx of fn is a value for a
// placeholder in an SQL query, which is the safe way to pass one. fn is then a
// function with a string parameter called query, as in database/sql, or sql,
// as in pgx, and the argument comes after it.
func isPlaceholderArg(fn *ssa.Function, argIdx int) bool {
	for i, param := range fn.Params {
		if name := param.Name(); (name == "query" || name == "sql") && types.Identical(param.Type(), types.Typ[types.String]) {
			return argIdx > i
		}
	}
	return false
}

// isDestination reports whether argument argIdx of fn is where the data goes,
// and not the data, as the first of fmt.Fprintf is.
func isDestination(fn *ssa.Function, argIdx int) bool {
	return argIdx < len(fn.Params) && fn.Params[argIdx].Type().String() == "io.Writer"
}

// funcPkgPath returns the package path for an SSA function, handling
// methods whose package is on the receiver type.
func funcPkgPath(fn *ssa.Function) string {
	if origin := fn.Origin(); origin != nil {
		fn = origin // an instance of a generic function has no package
	}
	if fn.Package() != nil {
		return fn.Package().Pkg.Path()
	}
	// For methods from other packages, try the receiver type.
	sig := fn.Signature
	recv := sig.Recv()
	if recv == nil {
		return ""
	}
	typ := recv.Type()
	if ptr, ok := typ.(*types.Pointer); ok {
		typ = ptr.Elem()
	}
	if named, ok := typ.(*types.Named); ok {
		if named.Obj().Pkg() != nil {
			return named.Obj().Pkg().Path()
		}
	}
	return ""
}

// locationOf returns a FileLocation for a token position.
func (t *Tracker) locationOf(pos token.Pos) analysis.FileLocation {
	if !pos.IsValid() {
		return analysis.FileLocation{}
	}
	return t.engine.LocationOf(pos)
}
