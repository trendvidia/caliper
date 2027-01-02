// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
)

const cleanSource = "package testpkg\n"

func newTestServer(t *testing.T, version string) *Server {
	t.Helper()
	srv, err := NewServer(version)
	if err != nil {
		t.Fatal(err)
	}
	srv.results = newResultCache(t.TempDir())
	return srv
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func total(t *testing.T, handler mcpserver.ToolHandlerFunc, args map[string]any) float64 {
	t.Helper()
	result, err := handler(context.Background(), makeRequest(args))
	if err != nil {
		t.Fatal(err)
	}
	return resultJSON(t, result)["total"].(float64)
}

// TestMCP_SourceChanges: an edited, a new and a deleted file each show in the
// next answer, through the result cache and through the engine cache alone,
// which is what a tool gets when its saved result does not apply (#64).
func TestMCP_SourceChanges(t *testing.T) {
	for _, through := range []string{"both caches", "engine cache"} {
		t.Run(through, func(t *testing.T) {
			srv := newTestServer(t, "test")
			handler := mcpserver.ToolHandlerFunc(srv.handleFindDeferInLoop)
			if through == "both caches" {
				handler = srv.cachedHandler("find_defer_in_loop", handler)
			}
			dir := setupMCPProject(t, map[string]string{"code.go": configTestSource})
			check := func(step string, want float64) {
				t.Helper()
				if got := total(t, handler, map[string]any{"path": dir}); got != want {
					t.Errorf("%s: %v findings, want %v", step, got, want)
				}
			}
			check("before", 1)
			write(t, filepath.Join(dir, "code.go"), cleanSource)
			check("edited", 0)
			write(t, filepath.Join(dir, "sub", "new.go"), configTestSource)
			check("new file", 1)
			if err := os.Remove(filepath.Join(dir, "sub", "new.go")); err != nil {
				t.Fatal(err)
			}
			check("deleted file", 0)

			_, before := srv.cache.stats()
			if through == "engine cache" {
				check("unchanged", 0)
				if _, after := srv.cache.stats(); after != before {
					t.Error("unchanged source was loaded again")
				}
			}
		})
	}
}

// TestMCP_SourceChanges_OutsidePath: what a package imports from its module
// decides what is found in it.
func TestMCP_SourceChanges_OutsidePath(t *testing.T) {
	srv := newTestServer(t, "test")
	handler := srv.cachedHandler("find_unchecked_error", srv.handleFindUncheckedError)
	dir := setupMCPProject(t, nil)
	dep := filepath.Join(dir, "dep", "dep.go")
	write(t, dep, "package dep\n\nfunc F() error { return nil }\n")
	write(t, filepath.Join(dir, "app", "app.go"), "package app\n\nimport \"testpkg/dep\"\n\nfunc f() { dep.F() }\n")
	args := map[string]any{"path": filepath.Join(dir, "app")}
	if got := total(t, handler, args); got != 1 {
		t.Errorf("before: %v findings, want 1", got)
	}
	write(t, dep, "package dep\n\nfunc F() {}\n")
	if got := total(t, handler, args); got != 0 {
		t.Errorf("the imported function returns no error any more: %v findings, want 0", got)
	}
}

// TestMCP_SourceChanges_ParentEngine: a path answered from its parent's
// engine sees edits too, also when several calls find it out of date at once.
func TestMCP_SourceChanges_ParentEngine(t *testing.T) {
	srv := newTestServer(t, "test")
	dir := setupMCPProject(t, nil)
	file := filepath.Join(dir, "sub", "code.go")
	write(t, file, configTestSource)
	if got := total(t, srv.handleFindDeferInLoop, map[string]any{"path": dir}); got != 1 {
		t.Fatalf("parent: %v findings, want 1", got)
	}
	write(t, file, cleanSource)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			result, err := srv.handleFindDeferInLoop(context.Background(), makeRequest(map[string]any{"path": filepath.Dir(file)}))
			if err != nil || result.IsError {
				t.Errorf("sub-path: %v %v", result, err)
				return
			}
			if text := result.Content[0].(mcpsdk.TextContent).Text; strings.Contains(text, "code.go") {
				t.Errorf("sub-path still reports the finding: %s", text)
			}
		})
	}
	wg.Wait()
}

// TestMCP_SourceChanges_OtherFiles: run_patterns reads .gcl files, and
// explain_match a Go file that need not be under the default path.
func TestMCP_SourceChanges_OtherFiles(t *testing.T) {
	srv := newTestServer(t, "test")
	dir := setupMCPProject(t, map[string]string{"code.go": "package testpkg\n\nfunc a() {}\nfunc f() { a() }\n"})

	gclFile := filepath.Join(t.TempDir(), "rules.gcl")
	rule := func(match string) string {
		return "version = 1\nname = \"t\"\nrules = [{ name = \"r\" severity = \"warning\" match = \"" + match + "\" message = \"m\" }]\n"
	}
	write(t, gclFile, rule("a()"))
	patterns := srv.cachedHandler("run_patterns", srv.handleRunPatterns)
	args := map[string]any{"path": dir, "gcl_file": gclFile}
	if got := total(t, patterns, args); got != 1 {
		t.Errorf("run_patterns: %v findings, want 1", got)
	}
	write(t, gclFile, rule("other()"))
	if got := total(t, patterns, args); got != 0 {
		t.Errorf("run_patterns after an edit of the .gcl file: %v findings, want 0", got)
	}

	explain := srv.cachedHandler("explain_match", srv.handleExplainMatch)
	matched := func() any {
		t.Helper()
		result, err := explain(context.Background(), makeRequest(map[string]any{
			"pattern": "a()", "file": filepath.Join(dir, "code.go"), "line": 4.0,
		}))
		if err != nil {
			t.Fatal(err)
		}
		return resultJSON(t, result)["matched"]
	}
	if got := matched(); got != true {
		t.Errorf("explain_match: matched %v, want true", got)
	}
	write(t, filepath.Join(dir, "code.go"), "package testpkg\n\nfunc a() {}\nfunc f() { println() }\n")
	if got := matched(); got != false {
		t.Errorf("explain_match after an edit: matched %v, want false", got)
	}
}

// TestMCP_ResultsOfAnotherVersion: an upgraded caliper does not answer with
// what the old one saved.
func TestMCP_ResultsOfAnotherVersion(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{"code.go": cleanSource})
	saved := t.TempDir()
	runs := 0
	call := func(version, build string) {
		t.Helper()
		srv := newTestServer(t, version)
		srv.results = newResultCache(saved)
		if build != "" {
			srv.build = build
		}
		handler := srv.cachedHandler("find_defer_in_loop", func(ctx context.Context, req mcpsdk.CallToolRequest) (*mcpsdk.CallToolResult, error) {
			runs++
			return srv.handleFindDeferInLoop(ctx, req)
		})
		total(t, handler, map[string]any{"path": dir})
	}
	for _, step := range []struct {
		version, build string
		want           int
	}{
		{"v1", "", 1},
		{"v1", "", 1}, // a restart reuses the result
		{"v2", "", 2},
		{"v2", "v2 rebuilt", 3},
	} {
		if call(step.version, step.build); runs != step.want {
			t.Errorf("version %s %s: %d runs in all, want %d", step.version, step.build, runs, step.want)
		}
	}
}

func TestSourceFingerprint(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{"code.go": cleanSource})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.go")
	write(t, outside, cleanSource)
	if err := os.Symlink(outside, filepath.Join(dir, "linked.go")); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(dir, "testdata", "src")
	write(t, filepath.Join(fixture, "f.go"), cleanSource)

	for _, tt := range []struct {
		name, path, edit string
		changes          bool
	}{
		{"source", dir, filepath.Join(dir, "code.go"), true},
		{"go.mod", dir, filepath.Join(dir, "go.mod"), true},
		{"path is a symlink", link, filepath.Join(dir, "code.go"), true},
		{"file is a symlink", dir, outside, true},
		{"testdata", dir, filepath.Join(fixture, "f.go"), false},
		{"path in testdata", fixture, filepath.Join(fixture, "f.go"), true},
		{"dot directory", dir, filepath.Join(dir, ".wt", "x.go"), false},
		{"not Go", dir, filepath.Join(dir, "README.md"), false},
	} {
		before := sourceFingerprint(tt.path)
		if again := sourceFingerprint(tt.path); again != before {
			t.Errorf("%s: fingerprint differs without an edit", tt.name)
		}
		old, _ := os.ReadFile(tt.edit)
		write(t, tt.edit, string(old)+"\n// edited\n")
		if changed := sourceFingerprint(tt.path) != before; changed != tt.changes {
			t.Errorf("%s: fingerprint changed %v, want %v", tt.name, changed, tt.changes)
		}
	}
}

func BenchmarkSourceFingerprint(b *testing.B) {
	dir := os.Getenv("CALIPER_BENCH_DIR")
	if dir == "" {
		b.Skip("set CALIPER_BENCH_DIR to a module")
	}
	for b.Loop() {
		sourceFingerprint(dir)
	}
}
