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
		{"add_missing_cleanup", s.handleAddMissingCleanup, map[string]any{"acquire_pattern": "$f, $err := os.Open($x)", "release_method": "Shut"}},
	} {
		t.Run(tool.name, func(t *testing.T) {
			source := strings.ReplaceAll(applySource, "X", "A")
			dir := setupMCPProject(t, map[string]string{"a.go": source})
			written := func() bool {
				text, err := os.ReadFile(filepath.Join(dir, "a.go"))
				if err != nil {
					t.Fatal(err)
				}
				return string(text) != source
			}
			const want = "f.Shut undefined"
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
