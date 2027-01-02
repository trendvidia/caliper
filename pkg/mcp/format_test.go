// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"context"
	"strings"
	"testing"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"
)

// TestMCP_Format: each tool that reports findings takes the format and the
// limits that the README gives for all of them (#94).
func TestMCP_Format(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{"a.go": strings.ReplaceAll(filePathSource, "X", "A")})
	s := newTestServer(t, "test")
	for name, tool := range map[string]struct {
		handler func(context.Context, mcpsdk.CallToolRequest) (*mcpsdk.CallToolResult, error)
		args    map[string]any
	}{
		"find_resource_leak":     {s.handleFindResourceLeak, map[string]any{"acquire_pattern": "$f, $err := os.Open($x)"}},
		"find_unchecked_error":   {s.handleFindUncheckedError, nil},
		"find_lock_violation":    {s.handleFindLockViolation, nil},
		"find_nil_deref":         {s.handleFindNilDeref, nil},
		"find_goroutine_leak":    {s.handleFindGoroutineLeak, nil},
		"find_sql_injection":     {s.handleFindSQLInjection, nil},
		"find_race_condition":    {s.handleFindRaceCondition, nil},
		"find_unlocked_field":    {s.handleFindUnlockedField, nil},
		"find_context_misuse":    {s.handleFindContextMisuse, map[string]any{"flag_todo": true}},
		"find_slice_append_race": {s.handleFindSliceAppendRace, nil},
		"find_error_swallow":     {s.handleFindErrorSwallow, nil},
		"find_defer_in_loop":     {s.handleFindDeferInLoop, nil},
		"check_paired_calls":     {s.handleCheckPairedCalls, map[string]any{"first_pattern": "$x.Lock()", "second_pattern": "$x.Nothing()"}},
	} {
		ask := func(param string, value any) string {
			args := map[string]any{param: value}
			for k, v := range tool.args {
				args[k] = v
			}
			got, isError := callPath(t, pathTool{handler: tool.handler, args: args}, dir)
			if isError {
				t.Errorf("%s: %s", name, got)
			}
			return got
		}
		if got := ask("format", "summary"); !strings.Contains(got, `"by_severity":{"`) {
			t.Errorf("%s, summary: %s", name, got)
		}
		if got := ask("max_findings", float64(1)); !strings.Contains(got, `"total":1`) {
			t.Errorf("%s, one finding: %s", name, got)
		}
	}
}
