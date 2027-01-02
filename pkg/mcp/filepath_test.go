// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	mcpserver "github.com/mark3labs/mcp-go/server"
)

// filePathSource has something to report for each tool. X is replaced, so that
// a package can hold it more than once.
const filePathSource = `package testpkg

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"sync"
)

type TX struct {
	mu sync.Mutex
	n  int
	N  int
}

func (t *TX) Set(n int) { t.mu.Lock(); t.n = n; t.mu.Unlock() }
func (t *TX) Get() int  { return t.n }

func (t *TX) Start() { n := t.N; t.mu.Lock(); t.n = n }
func (t *TX) Stop()  { t.mu.Unlock() }

func eachX(files []*os.File) {
	for _, f := range files {
		defer f.Close()
	}
}

func errorsX() {
	os.Remove("a")
	_ = os.Remove("b")
	_ = context.TODO()
}

func lockX(t *TX, stop bool) {
	t.mu.Lock()
	if stop {
		return
	}
	t.mu.Unlock()
}

func leakX() error {
	f, err := os.Open("a")
	if err != nil {
		return err
	}
	fmt.Println(f.Name())
	return nil
}

func nilX(flag bool) {
	f, err := os.Open("a")
	if flag {
		_ = f.Close()
	}
	_ = err
}

func raceX() (int, []int) {
	n, list := 0, []int{}
	go func() { n++ }()
	for i := range 3 {
		go func() { list = append(list, i) }()
	}
	n++
	return n, list
}

func goX() {
	go func() {
		for {
			fmt.Println()
		}
	}()
}

func queryX(db *sql.DB, r *http.Request) {
	rows, err := db.Query("select " + r.FormValue("x"))
	if err == nil {
		_ = rows.Close()
	}
}
`

// graphSource is for the tools that build a call graph. It imports nothing,
// because the graph takes in all that is imported.
const graphSource = `package testpkg

func flowX(v *in)    { sink(v.s) }
func closeX(f *file) { f.Close() }
`

type pathTool struct {
	name    string
	handler mcpserver.ToolHandlerFunc
	args    map[string]any
}

// callPath calls the tool on path and returns its answer, or its error.
func callPath(t *testing.T, tool pathTool, path string) (text string, isError bool) {
	t.Helper()
	args := map[string]any{"path": path}
	for k, v := range tool.args {
		args[k] = v
	}
	result, err := tool.handler(context.Background(), makeRequest(args))
	if err != nil {
		t.Fatal(err)
	}
	isError = result.IsError
	result.IsError = false
	return resultText(t, result), isError
}

// TestMCP_FilePath: each tool that reports locations answers for a file with
// what is in it, and for dir/... as for dir (#73).
func TestMCP_FilePath(t *testing.T) {
	t.Parallel()
	dir := setupMCPProject(t, map[string]string{
		"aa.go":     strings.ReplaceAll(filePathSource, "X", "A"),
		"bb.go":     strings.ReplaceAll(filePathSource, "X", "B"),
		"rules.gcl": "version = 1\nname = \"r\"\nrules = [\n  { name = \"remove\" severity = \"info\" match = \"os.Remove($x)\" }\n]\n",
	})
	graph := setupMCPProject(t, map[string]string{
		"aa.go":   strings.ReplaceAll(graphSource, "X", "A"),
		"bb.go":   strings.ReplaceAll(graphSource, "X", "B"),
		"defs.go": "package testpkg\n\ntype in struct{ s string }\ntype file struct{}\n\nfunc (*file) Close() {}\nfunc sink(string)    {}\n",
	})
	s := newTestServer(t, "test")
	closes := map[string]any{"pattern": "$x.Close()"}
	tools := []pathTool{
		{"find_pattern", s.handleFindPattern, closes},
		{"find_pattern negative", s.handleFindPattern, map[string]any{"pattern": "$x.Close()", "negative": true}},
		{"find_type_usage", s.handleFindTypeUsage, map[string]any{"type_name": "*os.File"}},
		{"find_resource_leak", s.handleFindResourceLeak, map[string]any{"acquire_pattern": "$f, $err := os.Open($x)", "release_method": "Close"}},
		{"find_unchecked_error", s.handleFindUncheckedError, nil},
		{"find_error_swallow", s.handleFindErrorSwallow, nil},
		{"find_lock_violation", s.handleFindLockViolation, nil},
		{"find_nil_deref", s.handleFindNilDeref, nil},
		{"check_path_property", s.handleCheckPathProperty, map[string]any{"from_pattern": "$x.mu.Lock()", "target_pattern": "$x.mu.Unlock()", "property": "always_after"}},
		{"find_goroutine_leak", s.handleFindGoroutineLeak, nil},
		{"find_sql_injection", s.handleFindSQLInjection, nil},
		{"find_race_condition", s.handleFindRaceCondition, nil},
		{"find_unlocked_field", s.handleFindUnlockedField, nil},
		{"find_context_misuse", s.handleFindContextMisuse, nil},
		{"find_slice_append_race", s.handleFindSliceAppendRace, nil},
		{"find_defer_in_loop", s.handleFindDeferInLoop, nil},
		{"find_taint_flow", s.handleFindTaintFlow, map[string]any{"source_type": "*testpkg.in", "sink_function": "testpkg.sink"}},
		{"find_call_sites", s.handleFindCallSites, map[string]any{"function_pattern": "$x.Close()"}},
		{"run_patterns", s.handleRunPatterns, map[string]any{"gcl_file": filepath.Join(dir, "rules.gcl")}},
		{"check_paired_calls", s.handleCheckPairedCalls, map[string]any{"first_pattern": "$x.mu.Lock()", "second_pattern": "$x.mu.TryLock()"}},
		{"find_stale_capture", s.handleFindStaleCapture, map[string]any{"capture_method": "Start", "reread_method": "Stop"}},
		{"apply_transform", s.handleApplyTransform, map[string]any{"match": "$x.Close()", "replace": "$x.Sync()"}},
		{"migrate_api", s.handleMigrateAPI, map[string]any{"rules": []any{map[string]any{"old": "$x.Close()", "new": "$x.Sync()"}}}},
		{"add_missing_cleanup", s.handleAddMissingCleanup, map[string]any{"acquire_pattern": "$f, $err := os.Open($x)", "release_method": "Close"}},
	}
	for _, tool := range tools {
		t.Run(tool.name, func(t *testing.T) {
			dir := dir
			if tool.name == "find_taint_flow" || tool.name == "find_call_sites" {
				dir = graph
			}
			all, _ := callPath(t, tool, dir)
			if !strings.Contains(all, "aa.go") || !strings.Contains(all, "bb.go") {
				t.Fatalf("the directory: %s", all)
			}
			for file, other := range map[string]string{"aa.go": "bb.go", "bb.go": "aa.go"} {
				got, _ := callPath(t, tool, filepath.Join(dir, file))
				if !strings.Contains(got, file) || strings.Contains(got, other) {
					t.Errorf("%s: %s", file, got)
				}
			}
			if got, _ := callPath(t, tool, dir+"/..."); got != all {
				t.Errorf("dir/...:\n%s\ndir:\n%s", got, all)
			}
		})
	}
	if n := s.cache.size(); n != 2 {
		t.Errorf("%d engines loaded, want one for each directory: a file is answered from its directory's", n)
	}
}

// TestMCP_FilePath_Context: the code around a file counts, though nothing in
// it is reported.
func TestMCP_FilePath_Context(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"get.go": "package testpkg\n\nfunc (c *C) Get() int { return c.n }\n",
		"set.go": "package testpkg\n\nimport \"sync\"\n\ntype C struct {\n\tmu sync.Mutex\n\tn  int\n}\n\nfunc (c *C) Set(n int) { c.mu.Lock(); c.n = n; c.mu.Unlock() }\n",
	})
	s := newTestServer(t, "test")
	for file, want := range map[string]float64{"get.go": 1, "set.go": 0} {
		if got := total(t, s.handleFindUnlockedField, map[string]any{"path": filepath.Join(dir, file)}); got != want {
			t.Errorf("%s: %v findings, want %v", file, got, want)
		}
	}
}

// TestMCP_FilePath_Line: a finding in a file counts as in it, also when a
// //line comment gives its place another name.
func TestMCP_FilePath_Line(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"a.go": strings.Replace(configTestSource, "func ", "//line a.tmpl:7\nfunc ", 1),
	})
	s := newTestServer(t, "test")
	tool := pathTool{handler: s.handleFindDeferInLoop}
	all, _ := callPath(t, tool, dir)
	if got, _ := callPath(t, tool, filepath.Join(dir, "a.go")); got != all || !strings.Contains(got, "a.tmpl") {
		t.Errorf("the file:\n%s\nthe directory:\n%s", got, all)
	}
}

// TestMCP_FilePath_Error: what is not analyzed is an error that says why, and
// not an answer without findings.
func TestMCP_FilePath_Error(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go":      configTestSource,
		"code_test.go": "package testpkg\n",
		"other.go":     "//go:build never\n\npackage testpkg\n",
		"gen.go":       "// Code generated by x. DO NOT EDIT.\n\npackage testpkg\n",
	})
	write(t, filepath.Join(dir, "broken", "b.go"), "package broken\n\nvar x int = \"\"\n")
	s := newTestServer(t, "test")
	for _, cached := range []bool{false, true} {
		for path, want := range map[string]string{
			"code_test.go": "test files", "other.go": "build constraint", "gen.go": "generated",
			"go.mod": "Pass a .go file or a directory", "missing.go": "no such file", "missing/...": "no such file",
			"broken/b.go": "errors",
		} {
			got, isError := callPath(t, pathTool{handler: s.handleFindDeferInLoop}, filepath.Join(dir, path))
			if !isError || !strings.Contains(got, want) {
				t.Errorf("%s, directory loaded %v: %q, want an error with %q", path, cached, got, want)
			}
		}
		// each error released the lock, or this would wait for ever
		if got := total(t, s.handleFindDeferInLoop, map[string]any{"path": dir}); got != 1 {
			t.Errorf("%v findings in the directory, want 1", got)
		}
	}
}

const applySource = `package testpkg

import "os"

func closeX(f *os.File) { _ = f.Close() }

func leakX() error {
	f, err := os.Open("a")
	if err != nil {
		return err
	}
	_ = f.Name()
	return nil
}
`

// TestMCP_FilePath_Apply: a transform of a file writes that file only.
func TestMCP_FilePath_Apply(t *testing.T) {
	rewrite := map[string]any{"match": "$x.Close()", "replace": "$x.Sync()"}
	migrate := map[string]any{"rules": []any{map[string]any{"old": "$x.Close()", "new": "$x.Sync()"}}}
	cleanup := map[string]any{"acquire_pattern": "$f, $err := os.Open($x)", "release_method": "Close"}
	for name, args := range map[string]map[string]any{"apply_transform": rewrite, "migrate_api": migrate, "add_missing_cleanup": cleanup} {
		t.Run(name, func(t *testing.T) {
			source := map[string]string{
				"aa.go": strings.ReplaceAll(applySource, "X", "A"),
				"bb.go": strings.ReplaceAll(applySource, "X", "B"),
			}
			dir := setupMCPProject(t, source)
			s := newTestServer(t, "test")
			handler := map[string]mcpserver.ToolHandlerFunc{
				"apply_transform": s.handleApplyTransform, "migrate_api": s.handleMigrateAPI, "add_missing_cleanup": s.handleAddMissingCleanup,
			}[name]
			args["preview"] = false
			if text, isError := callPath(t, pathTool{handler: handler, args: args}, filepath.Join(dir, "aa.go")); isError {
				t.Fatal(text)
			}
			for file, changed := range map[string]bool{"aa.go": true, "bb.go": false} {
				text, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil {
					t.Fatal(err)
				}
				if got := string(text) != source[file]; got != changed {
					t.Errorf("%s changed: %v, want %v", file, got, changed)
				}
			}
		})
	}
}

// TestMCP_DefaultPath_Dots: defaults.path can end in /..., also through the
// result cache.
func TestMCP_DefaultPath_Dots(t *testing.T) {
	dir := setupMCPProject(t, nil)
	write(t, filepath.Join(dir, "cmd", "x", "code.go"), configTestSource)
	writeConfig(t, dir, "defaults { path = \"./cmd/...\" }\n")
	t.Chdir(dir)
	s := newTestServer(t, "test")
	handler := s.cachedHandler("find_defer_in_loop", s.handleFindDeferInLoop)
	for range 2 {
		if got := total(t, handler, nil); got != 1 {
			t.Errorf("%v findings, want 1", got)
		}
	}
	write(t, filepath.Join(dir, "cmd", "x", "code.go"), "package x\n")
	if got := total(t, handler, nil); got != 0 {
		t.Errorf("%v findings after an edit, want 0", got)
	}
	for path, want := range map[string]string{"...": ".", "./...": ".", "/...": "/", "a/b/...": "a/b", "a": "a", "": "cmd"} {
		if got := s.defaultPath(path); got != want {
			t.Errorf("defaultPath(%q) = %q, want %q", path, got, want)
		}
	}
}

// TestMCP_FilePath_StdlibFork: a fork of the standard library is loaded in
// place of GOROOT's files, and a transform names the fork's file, not the
// installed one.
func TestMCP_FilePath_StdlibFork(t *testing.T) {
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goroot)), "src", "errors", "errors.go"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write(t, filepath.Join(dir, "go.mod"), "module std\n\ngo 1.23\n")
	file := filepath.Join(dir, "errors", "errors.go")
	write(t, file, string(source))
	s := newTestServer(t, "test")
	tool := pathTool{handler: s.handleApplyTransform, args: map[string]any{"match": "errorString{$x}", "replace": "errorString{$x}"}}
	for _, path := range []string{file, filepath.Dir(file)} {
		if got, _ := callPath(t, tool, path); !strings.Contains(got, `"file":"`+file) {
			t.Errorf("%s: %s", path, got)
		}
	}
	tool.args["replace"] = "missing{$x}"
	if got, _ := callPath(t, tool, file); !strings.Contains(got, file+":") || !strings.Contains(got, "undefined: missing") {
		t.Errorf("a replacement that does not compile: %s", got)
	}
}
