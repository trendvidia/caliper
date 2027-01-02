// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"context"
	"testing"
)

// TestMCP_TaintFlow_Note: an answer without flows says what was not followed,
// and one with flows does not (#79).
func TestMCP_TaintFlow_Note(t *testing.T) {
	srv := newTestServer(t, "test")
	dir := setupMCPProject(t, map[string]string{"code.go": `package testpkg

type Request struct{ Input string }

func query(q string) {}
func other(q string) {}

func handler(r *Request) { query("a" + r.Input); other("a") }
`})
	for sink, want := range map[string]float64{"query": 1, "other": 0} {
		result, err := srv.handleFindTaintFlow(context.Background(), makeRequest(map[string]any{
			"path": dir, "source_type": "*testpkg.Request", "sink_function": "testpkg." + sink,
		}))
		if err != nil {
			t.Fatal(err)
		}
		data := resultJSON(t, result)
		if _, note := data["note"]; data["total"] != want || note != (want == 0) {
			t.Errorf("%s: total %v, want %v; note %v", sink, data["total"], want, note)
		}
	}
}
