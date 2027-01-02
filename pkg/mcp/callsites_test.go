// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import "testing"

// TestMCP_FindCallSites_Algorithm: find_call_sites uses the algorithm it is
// called with, also after another tool built a call graph (#74).
func TestMCP_FindCallSites_Algorithm(t *testing.T) {
	dir := setupMCPProject(t, map[string]string{"a.go": `package testpkg

type closer interface{ Close() }
type a struct{}
type b struct{}

func (*a) Close() {}
func (*b) Close() {}

func direct(x *a) { x.Close() }
func through()    { var c closer = &b{}; c.Close() }
`})
	srv := newTestServer(t, "test")
	total(t, srv.handleFindTaintFlow, map[string]any{"path": dir, "source_type": "testpkg.a", "sink_function": "testpkg.direct"})
	// c never holds an *a, which CHA does not know
	for _, want := range []struct {
		algorithm string
		total     float64
	}{{"vta", 1}, {"cha", 2}, {"vta", 1}, {"", 2}} {
		args := map[string]any{"path": dir, "function_pattern": "x.Close()", "algorithm": want.algorithm}
		if got := total(t, srv.handleFindCallSites, args); got != want.total {
			t.Errorf("algorithm %q: %v call sites, want %v", want.algorithm, got, want.total)
		}
	}
}
