// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/trendvidia/caliper/pkg/config"
)

const configTestSource = `package testpkg

import "os"

func defers(files []*os.File) {
	for _, f := range files {
		defer f.Close()
	}
}
`

func writeConfig(t *testing.T, dir, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ".caliper.pxf"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestMCP_ProjectConfig: severities come from the config of the project
// analyzed, and then from the server's own. A rule the project disables still
// runs when its tool is called (#62).
func TestMCP_ProjectConfig(t *testing.T) {
	srv, err := NewServer("test")
	if err != nil {
		t.Fatal(err)
	}
	srv.results = newResultCache(t.TempDir())
	dir := setupMCPProject(t, map[string]string{"code.go": configTestSource})
	// through the result cache, as a client's call goes
	handler := srv.cachedHandler("find_defer_in_loop", srv.handleFindDeferInLoop)
	severity := func() string {
		t.Helper()
		result, err := handler(context.Background(), makeRequest(map[string]any{"path": dir}))
		if err != nil {
			t.Fatal(err)
		}
		hits := resultJSON(t, result)["hits"].([]any)
		if len(hits) != 1 {
			t.Fatalf("%d findings, want 1", len(hits))
		}
		return hits[0].(map[string]any)["sev"].(string)
	}

	if got := severity(); got != "warning" {
		t.Errorf("no config: %s, want warning", got)
	}
	// each edit has to show in the next answer, in spite of the caches
	writeConfig(t, dir, `severity = { defer_in_loop: "error" }`)
	if got := severity(); got != "error" {
		t.Errorf("project config: %s, want error", got)
	}
	writeConfig(t, dir, `rules { disable = ["defer_in_loop"] }`)
	if got := severity(); got != "warning" {
		t.Errorf("disabled rule: %s, want warning", got)
	}

	boot := t.TempDir()
	writeConfig(t, boot, `severity = { defer_in_loop: "info" }`)
	if srv.cfg, err = config.Load(boot); err != nil {
		t.Fatal(err)
	}
	if got := severity(); got != "info" {
		t.Errorf("server's config: %s, want info", got)
	}
	writeConfig(t, dir, `severity = { defer_in_loop: "error" }`)
	if got := severity(); got != "error" {
		t.Errorf("both configs: %s, want the project's error", got)
	}
	writeConfig(t, dir, `severity = {`)
	if got := severity(); got != "info" {
		t.Errorf("unreadable config: %s, want the server's info", got)
	}
}

func TestMCP_ProjectConfig_Infallible(t *testing.T) {
	srv, err := NewServer("test")
	if err != nil {
		t.Fatal(err)
	}
	dir := setupMCPProject(t, map[string]string{"code.go": `package testpkg

func Trace() error { return nil }

func f() { Trace() }
`})
	total := func() float64 {
		t.Helper()
		result, err := srv.handleFindUncheckedError(context.Background(), makeRequest(map[string]any{"path": dir}))
		if err != nil {
			t.Fatal(err)
		}
		return resultJSON(t, result)["total"].(float64)
	}
	if got := total(); got != 1 {
		t.Errorf("no config: %v findings, want 1", got)
	}
	writeConfig(t, dir, `infallible { functions = ["testpkg.Trace"] }`)
	if got := total(); got != 0 {
		t.Errorf("project config: %v findings, want 0", got)
	}
	if srv.cfg, err = config.Load(dir); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, dir, "")
	if got := total(); got != 0 {
		t.Errorf("server's config: %v findings, want 0", got)
	}
}

func TestMCP_PathProperty_Severity(t *testing.T) {
	srv, err := NewServer("test")
	if err != nil {
		t.Fatal(err)
	}
	dir := setupMCPProject(t, map[string]string{"code.go": `package testpkg

func a() {}
func b() {}
func f() { b() }
func g() { a(); b() }
`})
	writeConfig(t, dir, `severity = { path_property: "error" }`)
	result, err := srv.handleCheckPathProperty(context.Background(), makeRequest(map[string]any{
		"path": dir, "from_pattern": "b()", "target_pattern": "a()", "property": "always_before",
	}))
	if err != nil {
		t.Fatal(err)
	}
	text := resultText(t, result)
	if !strings.Contains(text, `"error"`) || strings.Contains(text, `"warning"`) {
		t.Errorf("severity not overridden: %s", text)
	}
}
