// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMCP_Transform_Compiles: each transform tool refuses to write code that
// does not compile, says so in the preview, and writes it on request (#93).
func TestMCP_Transform_Compiles(t *testing.T) {
	s := newTestServer(t, "test")
	for _, tool := range []pathTool{
		{"apply_transform", s.handleApplyTransform, map[string]any{"match": "$x.Close()", "replace": "$x.Shut()"}},
		{"migrate_api", s.handleMigrateAPI, map[string]any{"rules": []any{map[string]any{"old": "$x.Close()", "new": "$x.Shut()"}}}},
		{"add_missing_cleanup", s.handleAddMissingCleanup, map[string]any{"acquire_pattern": "$f, $err := os.Open($x)", "release_method": "Close"}},
	} {
		t.Run(tool.name, func(t *testing.T) {
			source, want := strings.ReplaceAll(applySource, "X", "A"), "f.Shut undefined"
			if tool.name == "add_missing_cleanup" {
				// the line after is out of the scope of f
				source, want = "package testpkg\n\nimport \"os\"\n\nfunc open() {\n\tif f, err := os.Open(\"a\"); err == nil { println(f.Name()) }\n}\n", "undefined: f"
			}
			dir := setupMCPProject(t, map[string]string{"a.go": source})
			written := func() bool {
				text, err := os.ReadFile(filepath.Join(dir, "a.go"))
				if err != nil {
					t.Fatal(err)
				}
				return string(text) != source
			}
			if got, isError := callPath(t, tool, dir); isError || !strings.Contains(got, want) || !strings.Contains(got, "allow_errors") {
				t.Errorf("preview: %s", got)
			}
			tool.args["preview"] = false
			if got, isError := callPath(t, tool, dir); !isError || !strings.Contains(got, want) || !strings.Contains(got, "Nothing was written") || written() {
				t.Errorf("apply, written %v: %s", written(), got)
			}
			tool.args["allow_errors"] = true
			if got, isError := callPath(t, tool, dir); isError || !strings.Contains(got, want) || !written() {
				t.Errorf("allow_errors, written %v: %s", written(), got)
			}
		})
	}
}

func TestShownErrors(t *testing.T) {
	errs := make([]string, maxCompileErrors+3)
	if got := shownErrors(errs); len(got) != maxCompileErrors+1 || got[maxCompileErrors] != "and 3 more" {
		t.Errorf("%q", got)
	}
	if got := shownErrors(errs[:maxCompileErrors]); len(got) != maxCompileErrors {
		t.Errorf("%d errors shown, want all", len(got))
	}
}

// TestMCP_TypeConstraints: a tool that takes type_constraints applies them, and
// an invalid one is an error (#96).
func TestMCP_TypeConstraints(t *testing.T) {
	dir := setupMCPProject(t, nil)
	write(t, filepath.Join(dir, "client", "c.go"), "package client\n\ntype A struct{}\ntype B struct{}\n\nfunc (*A) Do()  {}\nfunc (*B) Do()  {}\nfunc (*A) Run() {}\nfunc (*B) Run() {}\n")
	write(t, filepath.Join(dir, "use.go"), "package testpkg\n\nimport \"testpkg/client\"\n\nfunc use(a *client.A, b *client.B) {\n\ta.Do()\n\tb.Do()\n}\n")
	s := newTestServer(t, "test")
	for _, tool := range []struct {
		name string
		call func(constraints any) pathTool
	}{
		{"find_pattern", func(c any) pathTool {
			return pathTool{handler: s.handleFindPattern, args: map[string]any{"pattern": "$x.Do()", "type_constraints": c}}
		}},
		{"apply_transform", func(c any) pathTool {
			return pathTool{handler: s.handleApplyTransform, args: map[string]any{"match": "$x.Do()", "replace": "$x.Run()", "type_constraints": c}}
		}},
		{"migrate_api", func(c any) pathTool {
			return pathTool{handler: s.handleMigrateAPI, args: map[string]any{"rules": []any{map[string]any{"old": "$x.Do()", "new": "$x.Run()", "type_constraints": c}}}}
		}},
	} {
		for _, typ := range []string{"*client.A", "A", "*testpkg/client.A"} {
			got, isError := callPath(t, tool.call(map[string]any{"x": typ}), dir)
			if isError || !strings.Contains(got, "use.go:6") && !strings.Contains(got, `"line":6`) || strings.Contains(got, "use.go:7") || strings.Contains(got, `"line":7`) {
				t.Errorf("%s, %s: %s", tool.name, typ, got)
			}
		}
		for _, invalid := range []any{map[string]any{"y": "A"}, map[string]any{"x": 1}, "A"} {
			if got, isError := callPath(t, tool.call(invalid), dir); !isError {
				t.Errorf("%s, %v: no error but %s", tool.name, invalid, got)
			}
		}
	}
	names := pathTool{handler: s.handleFindPattern, args: map[string]any{"pattern": "$x.Do()", "name_constraints": map[string]any{"y": "a"}}}
	if got, isError := callPath(t, names, dir); !isError {
		t.Errorf("name_constraints: no error but %s", got)
	}
}

// TestMCP_Cleanup_Style: a deferred call is the only style, and another one is
// an error and not a call in the wrong place (#99).
func TestMCP_Cleanup_Style(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{"a.go": strings.ReplaceAll(applySource, "X", "A")})
	s := newTestServer(t, "test")
	for style, isErr := range map[string]bool{"": false, "defer": false, "explicit": true} {
		tool := pathTool{handler: s.handleAddMissingCleanup, args: map[string]any{"acquire_pattern": "$f, $err := os.Open($x)", "cleanup_style": style}}
		got, isError := callPath(t, tool, dir)
		if isError != isErr || !strings.Contains(got, "defer") {
			t.Errorf("%q: %s", style, got)
		}
	}
}

// TestMCP_ResourceLeak_NoMethod: a release method that nothing has is an error,
// as no finding would read as no leak (#103).
func TestMCP_ResourceLeak_NoMethod(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{"a.go": strings.ReplaceAll(applySource, "X", "A")})
	s := newTestServer(t, "test")
	tool := pathTool{handler: s.handleFindResourceLeak, args: map[string]any{"acquire_pattern": "$f, $err := os.Open($x)", "release_method": "Shut"}}
	if got, isError := callPath(t, tool, dir); !isError || !strings.Contains(got, "has a method Shut") {
		t.Error(got)
	}
}
