// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mcpserver "github.com/mark3labs/mcp-go/server"
)

const subPathSource = `package PKG

import (
	"fmt"
	"os"
)

type T struct{ f *os.File }

func (t *T) each(files []*os.File) {
	for _, f := range files {
		defer f.Close()
	}
	t.f.Close()
	fmt.Println(t)
}

func more(t *T) {
	os.Remove("a")
	t.f.Close()
}
`

// TestMCP_SubPath: a call on a directory gives the same answer, to the byte,
// whether or not its parent was analyzed first (#67).
func TestMCP_SubPath(t *testing.T) {
	dir := setupMCPProject(t, nil)
	source := func(path string) {
		name := filepath.Base(filepath.Dir(path))
		write(t, filepath.Join(dir, path), strings.Replace(subPathSource, "PKG", name, 1))
	}
	write(t, filepath.Join(dir, "root.go"), strings.Replace(subPathSource, "PKG", "testpkg", 1))
	source("sub/a.go")
	source("sub/deep/b.go")
	source("sub/deeper/c.go")
	source("subway/d.go") // not in sub, though its name starts the same
	source("nested/e.go")
	write(t, filepath.Join(dir, "nested", "go.mod"), "module nested\n\ngo 1.23\n")
	source("sub/testdata/fixture/f.go")
	write(t, filepath.Join(dir, "broken", "g.go"), "package broken\n\nvar x int = \"\"\n")
	write(t, filepath.Join(dir, "empty", "README.md"), "no code\n")

	type tool struct {
		name    string
		handler func(*Server) mcpserver.ToolHandlerFunc
		args    map[string]any
	}
	tools := []tool{
		{"find_defer_in_loop", func(s *Server) mcpserver.ToolHandlerFunc { return s.handleFindDeferInLoop }, nil},
		{"find_unchecked_error", func(s *Server) mcpserver.ToolHandlerFunc { return s.handleFindUncheckedError }, nil},
		{"find_pattern", func(s *Server) mcpserver.ToolHandlerFunc { return s.handleFindPattern }, map[string]any{"pattern": "$x.Close()"}},
		{"find_type_usage", func(s *Server) mcpserver.ToolHandlerFunc { return s.handleFindTypeUsage }, map[string]any{"type_name": "T"}},
		{"find_call_sites", func(s *Server) mcpserver.ToolHandlerFunc { return s.handleFindCallSites }, map[string]any{"function_pattern": "$x.Close()"}},
		{"apply_transform", func(s *Server) mcpserver.ToolHandlerFunc { return s.handleApplyTransform }, map[string]any{"match": "$x.Close()", "replace": "$x.Sync()"}},
	}
	call := func(srv *Server, tl tool, path string) string {
		t.Helper()
		args := map[string]any{"path": filepath.Join(dir, path)}
		for k, v := range tl.args {
			args[k] = v
		}
		result, err := tl.handler(srv)(context.Background(), makeRequest(args))
		if err != nil {
			t.Fatal(err)
		}
		if result.IsError {
			return "error"
		}
		return resultText(t, result)
	}

	warm := newTestServer(t, "test")
	for _, tl := range tools {
		if tl.name == "find_call_sites" {
			continue // the packages are loaded; its graph would be for the root
		}
		if got := call(warm, tl, "."); !strings.Contains(got, "root.go") || !strings.Contains(got, "subway") {
			t.Fatalf("%s on the root: %s", tl.name, got)
		}
	}
	for path, hasCode := range map[string]bool{
		"sub": true, "sub/deep": true, "nested": true, "sub/testdata/fixture": true, "broken": false, "empty": false,
	} {
		t.Run(path, func(t *testing.T) {
			cold := newTestServer(t, "test")
			for _, tl := range tools {
				if tl.name == "find_call_sites" && path != "sub" {
					continue // one call graph is enough, and slow
				}
				want, got := call(cold, tl, path), call(warm, tl, path)
				if got != want {
					t.Errorf("%s after the root:\n%s\non its own:\n%s", tl.name, got, want)
				}
				if (want != "error") != hasCode {
					t.Errorf("%s: %s", tl.name, want)
				}
				if strings.Contains(want, `\u0026{`) {
					t.Errorf("%s: a struct for a binding: %s", tl.name, want)
				}
			}
		})
	}
}

// TestMCP_SubPath_Engine: a path under a loaded one is not loaded again, and
// keeps its engine, and with it the call graph, from call to call.
func TestMCP_SubPath_Engine(t *testing.T) {
	srv := newTestServer(t, "test")
	dir := setupMCPProject(t, map[string]string{"code.go": cleanSource})
	sub := filepath.Join(dir, "sub")
	write(t, filepath.Join(sub, "code.go"), cleanSource)
	engine := func(path string) any {
		t.Helper()
		e, release, err := srv.getEngine(path)
		if err != nil {
			t.Fatal(err)
		}
		release()
		return e.Engine
	}
	root := engine(dir)
	first := engine(sub)
	if first == root {
		t.Error("the root's engine was used for sub as it is")
	}
	if engine(sub) != first {
		t.Error("sub got a new engine without an edit")
	}
	if n := srv.cache.size(); n != 1 {
		t.Errorf("%d engines loaded, want 1", n)
	}
	write(t, filepath.Join(sub, "code.go"), configTestSource)
	engine(dir)
	if engine(sub) == first {
		t.Error("sub kept its engine after an edit")
	}
}

// TestMCP_SubPath_Apply: a transform of a directory writes nothing outside it.
func TestMCP_SubPath_Apply(t *testing.T) {
	srv := newTestServer(t, "test")
	dir := setupMCPProject(t, map[string]string{"code.go": configTestSource})
	write(t, filepath.Join(dir, "sub", "code.go"), configTestSource)
	total(t, srv.handleFindDeferInLoop, map[string]any{"path": dir})
	result, err := srv.handleApplyTransform(context.Background(), makeRequest(map[string]any{
		"path": filepath.Join(dir, "sub"), "match": "$x.Close()", "replace": "$x.Sync()", "preview": false,
	}))
	if err != nil {
		t.Fatal(err)
	}
	resultText(t, result)
	for file, changed := range map[string]bool{"code.go": false, "sub/code.go": true} {
		text, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(text), "Sync()"); got != changed {
			t.Errorf("%s changed: %v, want %v", file, got, changed)
		}
	}
}
