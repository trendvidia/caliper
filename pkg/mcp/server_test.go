// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"
)

// setupMCPProject creates a temp Go project with the given source files
// and returns the directory path.
func setupMCPProject(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module testpkg\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func makeRequest(args map[string]any) mcpsdk.CallToolRequest {
	return mcpsdk.CallToolRequest{
		Params: mcpsdk.CallToolParams{
			Arguments: args,
		},
	}
}

func resultText(t *testing.T, result *mcpsdk.CallToolResult) string {
	t.Helper()
	if result.IsError {
		for _, c := range result.Content {
			if tc, ok := c.(mcpsdk.TextContent); ok {
				t.Fatalf("tool returned error: %s", tc.Text)
			}
		}
	}
	for _, c := range result.Content {
		if tc, ok := c.(mcpsdk.TextContent); ok {
			return tc.Text
		}
	}
	t.Fatal("no text content in result")
	return ""
}

func resultJSON(t *testing.T, result *mcpsdk.CallToolResult) map[string]any {
	t.Helper()
	text := resultText(t, result)
	var data map[string]any
	if err := json.Unmarshal([]byte(text), &data); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, text)
	}
	return data
}

// --------------------------------------------------------------------------
// find_pattern
// --------------------------------------------------------------------------

func TestMCP_FindPattern(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

import "io"

func example(c io.Closer) {
	c.Close()
}
`,
	})

	srv, err := NewServer("test")
	if err != nil {
		t.Fatal(err)
	}

	req := makeRequest(map[string]any{
		"pattern": "$x.Close()",
		"path":    dir,
	})

	result, err := srv.handleFindPattern(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	total := data["total"].(float64)
	if total == 0 {
		t.Error("expected at least one match for $x.Close()")
	}
}

func TestMCP_FindPattern_NoMatch(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

func example() {
	x := 1
	_ = x
}
`,
	})

	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"pattern": "$x.FooBar()",
		"path":    dir,
	})

	result, err := srv.handleFindPattern(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	total := data["total"].(float64)
	if total != 0 {
		t.Errorf("expected 0 matches, got %v", total)
	}
}

func TestMCP_FindPattern_ContextFilters(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

type widget struct{}

func (w *widget) SetText(s string) {}

func do(f func()) { f() }

func direct(w *widget) {
	w.SetText("direct")
}

func background(w *widget) {
	go func() {
		w.SetText("goroutine")
	}()
}

func wrapped(w *widget) {
	go func() {
		do(func() {
			w.SetText("wrapped")
		})
	}()
}
`,
	})

	srv, err := NewServer("test")
	if err != nil {
		t.Fatal(err)
	}

	req := makeRequest(map[string]any{
		"pattern":    "$w.SetText($msg)",
		"path":       dir,
		"inside":     []any{"go"},
		"not_inside": []any{"call:do"},
	})

	result, err := srv.handleFindPattern(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	total := data["total"].(float64)
	// Only background's SetText qualifies: direct is not inside go,
	// wrapped is excused by the do(...) wrapper.
	if total != 1 {
		t.Errorf("expected 1 match, got %v", total)
	}
}

func TestMCP_FindPattern_InvalidContextSpec(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": "package testpkg\n\nfunc f() {}\n",
	})

	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"pattern": "$x.Close()",
		"path":    dir,
		"inside":  []any{"goroutine"},
	})

	result, err := srv.handleFindPattern(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid context spec")
	}
}

func TestMCP_FindPattern_ContextSpecShapes(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

type widget struct{}

func (w *widget) SetText(s string) {}

func background(w *widget) {
	go func() {
		w.SetText("goroutine")
	}()
}
`,
	})

	srv, err := NewServer("test")
	if err != nil {
		t.Fatal(err)
	}

	// A bare string is accepted as a one-element list.
	req := makeRequest(map[string]any{
		"pattern": "$w.SetText($msg)",
		"path":    dir,
		"inside":  "go",
	})
	result, err := srv.handleFindPattern(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("bare-string inside spec should be accepted: %v", resultText(t, result))
	}
	data := resultJSON(t, result)
	if total := data["total"].(float64); total != 1 {
		t.Errorf("bare-string inside spec: expected 1 match, got %v", total)
	}

	// Malformed shapes are errors, not silently-ignored filters.
	for name, bad := range map[string]any{
		"number":             42,
		"non-string element": []any{"go", 42},
	} {
		req := makeRequest(map[string]any{
			"pattern": "$w.SetText($msg)",
			"path":    dir,
			"inside":  bad,
		})
		result, err := srv.handleFindPattern(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if !result.IsError {
			t.Errorf("%s inside spec: expected error result", name)
		}
	}
}

// --------------------------------------------------------------------------
// find_type_usage
// --------------------------------------------------------------------------

func TestMCP_FindTypeUsage(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

type Config struct{ Name string }

func use() {
	c := Config{Name: "test"}
	_ = c
}
`,
	})

	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"type_name": "Config",
		"path":      dir,
	})

	result, err := srv.handleFindTypeUsage(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	total := data["total"].(float64)
	if total == 0 {
		t.Error("expected at least one usage of Config")
	}
}

// --------------------------------------------------------------------------
// find_resource_leak
// --------------------------------------------------------------------------

func TestMCP_FindResourceLeak(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

import "os"

func leaky() {
	f, _ := os.Open("test.txt")
	_ = f
}
`,
	})

	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"acquire_pattern": "$f, $_ := os.Open($path)",
		"release_method":  "Close",
		"path":            dir,
	})

	result, err := srv.handleFindResourceLeak(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	total := data["total"].(float64)
	if total == 0 {
		t.Error("expected at least one resource leak finding")
	}
}

// --------------------------------------------------------------------------
// find_unchecked_error
// --------------------------------------------------------------------------

func TestMCP_FindUncheckedError(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

import "os"

func bad() {
	f, _ := os.Open("test.txt")
	f.Close()
}
`,
	})

	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"path": dir,
	})

	result, err := srv.handleFindUncheckedError(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	total := data["total"].(float64)
	if total == 0 {
		t.Error("expected at least one unchecked error finding")
	}
}

// --------------------------------------------------------------------------
// find_lock_violation
// --------------------------------------------------------------------------

func TestMCP_FindLockViolation(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

import "sync"

func noUnlock() {
	var mu sync.Mutex
	mu.Lock()
}
`,
	})

	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"path": dir,
	})

	result, err := srv.handleFindLockViolation(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	total := data["total"].(float64)
	if total == 0 {
		t.Error("expected at least one lock violation finding")
	}
}

// --------------------------------------------------------------------------
// apply_transform (preview)
// --------------------------------------------------------------------------

func TestMCP_ApplyTransform_Preview(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

import "io"

func example(c io.Closer) {
	c.Close()
}
`,
	})

	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"match":   "$x.Close()",
		"replace": "$x.Release()",
		"path":    dir,
		"preview": true,
	})

	result, err := srv.handleApplyTransform(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	if data["preview"] != true {
		t.Error("expected preview=true")
	}
	total := data["total_changes"].(float64)
	if total == 0 {
		t.Error("expected at least one change in preview")
	}

	// Verify file was NOT modified (preview mode).
	content, _ := os.ReadFile(filepath.Join(dir, "code.go"))
	if strings.Contains(string(content), "Release") {
		t.Error("file should not be modified in preview mode")
	}
}

// --------------------------------------------------------------------------
// list_equivalences
// --------------------------------------------------------------------------

func TestMCP_ListEquivalences(t *testing.T) {
	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"category": "all",
	})

	result, err := srv.handleListEquivalences(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	total := data["total"].(float64)
	if total == 0 {
		t.Error("expected at least one equivalence")
	}
}

// --------------------------------------------------------------------------
// check_path_property
// --------------------------------------------------------------------------

func TestMCP_CheckPathProperty_AlwaysBefore(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

func process() {
	doWork()
}

func validate() {}
func doWork()   {}
`,
	})

	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"from_pattern":   "doWork()",
		"target_pattern": "validate()",
		"property":       "always_before",
		"path":           dir,
	})

	result, err := srv.handleCheckPathProperty(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	// validate() is NOT called before doWork() → should report violation.
	total := data["total"].(float64)
	if total == 0 {
		t.Error("expected violation: validate() not called before doWork()")
	}
}

// --------------------------------------------------------------------------
// Error handling
// --------------------------------------------------------------------------

func TestMCP_InvalidPattern(t *testing.T) {
	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"pattern": "$",
		"path":    ".",
	})

	result, err := srv.handleFindPattern(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	if !result.IsError {
		t.Error("expected error result for invalid pattern")
	}
}

// --------------------------------------------------------------------------
// Engine caching
// --------------------------------------------------------------------------

func TestServer_EngineCaching(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

import "io"

func example(c io.Closer) {
	c.Close()
}
`,
	})

	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"pattern": "$x.Close()",
		"path":    dir,
	})

	// First call populates cache.
	result1, err := srv.handleFindPattern(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	data1 := resultJSON(t, result1)

	// Second call should use cached engine.
	result2, err := srv.handleFindPattern(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	data2 := resultJSON(t, result2)

	if data1["total"] != data2["total"] {
		t.Errorf("cached result mismatch: %v vs %v", data1["total"], data2["total"])
	}

	// Verify cache entry exists.
	if cached := srv.cache.size(); cached != 1 {
		t.Errorf("expected 1 cached engine, got %d", cached)
	}
}

// --------------------------------------------------------------------------
// Progress notifications
// --------------------------------------------------------------------------

func TestProgress_NoToken(t *testing.T) {
	// When no progress token is in the request, newProgress should
	// return a no-op notifier that doesn't panic.
	req := makeRequest(map[string]any{"pattern": "$x.Close()"})
	prog := newProgress(context.Background(), req)
	if prog.active() {
		t.Error("expected inactive progress without token")
	}
	// Should be safe to call send even when inactive.
	prog.send(1, 3, "test")
}

func TestProgress_WithToken(t *testing.T) {
	// Verify that newProgress extracts the token from Meta.
	token := "test-token-123"
	req := mcpsdk.CallToolRequest{
		Params: mcpsdk.CallToolParams{
			Arguments: map[string]any{"pattern": "$x.Close()"},
			Meta:      &mcpsdk.Meta{ProgressToken: token},
		},
	}
	prog := newProgress(context.Background(), req)
	// Token should be set, but server won't be available from plain context.
	if prog.token == nil {
		t.Error("expected non-nil progress token")
	}
}

func TestServer_CacheInvalidation(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

func greet() string {
	return hello()
}

func hello() string { return "hi" }
`,
	})

	srv, _ := NewServer("test")

	// Populate cache.
	req := makeRequest(map[string]any{
		"pattern": "hello()",
		"path":    dir,
	})
	_, err := srv.handleFindPattern(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	if cached := srv.cache.size(); cached != 1 {
		t.Fatalf("expected 1 cached engine, got %d", cached)
	}

	// Apply a non-preview transform (should invalidate cache).
	transformReq := makeRequest(map[string]any{
		"match":        "hello()",
		"replace":      "howdy()",
		"path":         dir,
		"preview":      false,
		"allow_errors": true, // howdy is not declared yet
	})
	_, err = srv.handleApplyTransform(context.Background(), transformReq)
	if err != nil {
		t.Fatal(err)
	}

	if cached := srv.cache.size(); cached != 0 {
		t.Errorf("expected 0 cached engines after invalidation, got %d", cached)
	}

	// Verify file was actually modified on disk.
	content, _ := os.ReadFile(filepath.Join(dir, "code.go"))
	if !strings.Contains(string(content), "howdy()") {
		t.Error("expected file to contain howdy() after transform")
	}
}

// --------------------------------------------------------------------------
// check_paired_calls / find_stale_capture (issue #8)
// --------------------------------------------------------------------------

func TestMCP_CheckPairedCalls(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

type anim struct{}

func (a *anim) Start() {}
func (a *anim) Stop()  {}

type good struct{ a *anim }

func (g *good) Show() { g.a.Start() }
func (g *good) Hide() { g.a.Stop() }

type leaky struct{ a *anim }

func (l *leaky) Show() { l.a.Start() }
`,
	})

	srv, err := NewServer("test")
	if err != nil {
		t.Fatal(err)
	}

	req := makeRequest(map[string]any{
		"first_pattern":  "$x.Start()",
		"second_pattern": "$x.Stop()",
		"path":           dir,
	})

	result, err := srv.handleCheckPairedCalls(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	total := data["total"].(float64)
	if total != 1 {
		t.Errorf("expected 1 unpaired call (leaky.Show), got %v", total)
	}
}

func TestMCP_CheckPairedCalls_InvalidPattern(t *testing.T) {
	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"first_pattern":  "$",
		"second_pattern": "$x.Stop()",
	})
	result, err := srv.handleCheckPairedCalls(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Error("expected error result for invalid pattern")
	}
}

func TestMCP_FindStaleCapture(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{
		"code.go": `package testpkg

type Bar struct {
	Segments []int
}

type barRenderer struct {
	bar      *Bar
	segments []int
}

func (r *barRenderer) Refresh() {}

func (b *Bar) CreateRenderer() *barRenderer {
	return &barRenderer{bar: b, segments: b.Segments}
}
`,
	})

	srv, err := NewServer("test")
	if err != nil {
		t.Fatal(err)
	}

	req := makeRequest(map[string]any{
		"capture_method": "CreateRenderer",
		"reread_method":  "Refresh",
		"path":           dir,
	})

	result, err := srv.handleFindStaleCapture(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	data := resultJSON(t, result)
	total := data["total"].(float64)
	if total != 1 {
		t.Errorf("expected 1 stale capture (Bar.Segments), got %v", total)
	}
}

func TestMCP_FindStaleCapture_MissingParams(t *testing.T) {
	srv, _ := NewServer("test")
	req := makeRequest(map[string]any{
		"capture_method": "CreateRenderer",
	})
	result, err := srv.handleFindStaleCapture(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Error("expected error result when reread_method is missing")
	}
}
