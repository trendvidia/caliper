// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package config

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/trendvidia/protos"
)

func TestLoad_NoFile(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.DefaultPath() != "." {
		t.Errorf("expected default path '.', got %q", cfg.DefaultPath())
	}
	if !cfg.SkipGenerated() {
		t.Error("expected SkipGenerated true by default")
	}
}

func TestLoad_WithFile(t *testing.T) {
	dir := t.TempDir()
	pxfData := `
severity = {
  resource_leak: "error"
  unchecked_error: "warning"
}
rules {
  enable = ["resource_leak", "unchecked_error"]
  disable = ["lock_violation"]
}
engine {
  skip_generated = false
  build_tags = ["integration"]
  max_cache_entries = 16
}
defaults {
  path = "./cmd/..."
  preview = false
}
`
	if err := os.WriteFile(filepath.Join(dir, ".caliper.pxf"), []byte(pxfData), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.SeverityFor("resource_leak", "info") != "error" {
		t.Error("expected resource_leak severity override to 'error'")
	}
	if cfg.SeverityFor("unknown", "info") != "info" {
		t.Error("expected fallback to default severity")
	}

	if !cfg.RuleEnabled("resource_leak") {
		t.Error("expected resource_leak to be enabled")
	}
	if cfg.RuleEnabled("lock_violation") {
		t.Error("expected lock_violation to be disabled")
	}
	if cfg.RuleEnabled("goroutine_leak") {
		t.Error("expected goroutine_leak to be disabled (not in enable list)")
	}

	if cfg.SkipGenerated() {
		t.Error("expected SkipGenerated false")
	}

	if tags := cfg.BuildTags(); len(tags) != 1 || tags[0] != "integration" {
		t.Errorf("unexpected build tags: %v", tags)
	}

	if cfg.MaxCacheEntries() != 16 {
		t.Errorf("expected max_cache_entries 16, got %d", cfg.MaxCacheEntries())
	}

	if cfg.DefaultPath() != "./cmd/..." {
		t.Errorf("expected default path './cmd/...', got %q", cfg.DefaultPath())
	}
}

func TestLoad_ParentDirectory(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "sub", "dir")
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}

	pxfData := `severity = { test_rule: "error" }`
	if err := os.WriteFile(filepath.Join(parent, ".caliper.pxf"), []byte(pxfData), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(child)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.SeverityFor("test_rule", "info") != "error" {
		t.Error("expected config loaded from parent directory")
	}
}

func TestRuleEnabled_NoConfig(t *testing.T) {
	var cfg *Config
	if !cfg.RuleEnabled("anything") {
		t.Error("nil config should enable all rules")
	}
}

func TestRuleEnabled_EmptyLists(t *testing.T) {
	cfg := &Config{pb: nil}
	if !cfg.RuleEnabled("anything") {
		t.Error("empty config should enable all rules")
	}
}

func TestGCLPatterns_Glob(t *testing.T) {
	dir := t.TempDir()
	patternsDir := filepath.Join(dir, "patterns")
	if err := os.MkdirAll(patternsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.gcl", "b.gcl"} {
		if err := os.WriteFile(filepath.Join(patternsDir, name), []byte("test"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	pxfData := `patterns = ["patterns/*.gcl"]`
	if err := os.WriteFile(filepath.Join(dir, ".caliper.pxf"), []byte(pxfData), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := cfg.GCLPatterns(dir)
	if len(files) != 2 {
		t.Errorf("GCLPatterns = %d files, want 2: %v", len(files), files)
	}
}

func TestGCLPatterns_NilConfig(t *testing.T) {
	var cfg *Config
	files := cfg.GCLPatterns("/tmp")
	if len(files) != 0 {
		t.Errorf("expected empty, got %v", files)
	}
}

// A .caliper.pxf that binds one thing twice is refused. protowire-go v1.3.2
// kept the last value and merged repeated blocks, so one of the two settings
// was silently lost; v1.11.0 and v1.12.0 made these errors. Repeated fields
// still concatenate, and distinct map keys across two bindings still merge.
func TestLoad_DuplicateBindings(t *testing.T) {
	refused := map[string]string{
		"singular field": "defaults { path = \"a\"\n path = \"b\" }\n",
		"block":          "engine { skip_cgo = true }\nengine { skip_generated = true }\n",
		"map key":        "severity = { resource_leak: \"error\"\n resource_leak: \"info\" }\n",
	}
	for name, data := range refused {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, ".caliper.pxf"), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(dir); err == nil {
				t.Fatalf("expected an error for %q", data)
			}
		})
	}

	t.Run("repeated and distinct keys still merge", func(t *testing.T) {
		dir := t.TempDir()
		data := "patterns = [\"a.gcl\"]\npatterns = [\"b.gcl\"]\n" +
			"severity = { resource_leak: \"error\" }\nseverity = { unchecked_error: \"info\" }\n"
		if err := os.WriteFile(filepath.Join(dir, ".caliper.pxf"), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(cfg.pb.Patterns); got != 2 {
			t.Errorf("patterns: got %d, want 2", got)
		}
		if got := cfg.SeverityFor("resource_leak", ""); got != "error" {
			t.Errorf("resource_leak: got %q", got)
		}
		if got := cfg.SeverityFor("unchecked_error", ""); got != "info" {
			t.Errorf("unchecked_error: got %q", got)
		}
	})
}

// TestEngineOptions_Defaults: an engine field left out keeps its documented
// default, whatever else the block sets (#65).
func TestEngineOptions_Defaults(t *testing.T) {
	for _, c := range []struct {
		text                       string
		engine, skipGenerated, cgo bool
	}{
		{``, false, true, true},
		{`engine {}`, true, true, true},
		{`engine { build_tags = ["integration"] }`, true, true, true},
		{`engine { skip_generated = false }`, true, false, true},
		{`engine { skip_cgo = false }`, true, true, false},
		{`engine { skip_generated = true skip_cgo = false }`, true, true, false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".caliper.pxf"), []byte(c.text), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		opts := cfg.EngineOptions()
		if cfg.HasEngine() != c.engine || opts.SkipGenerated != c.skipGenerated || opts.SkipCgo != c.cgo {
			t.Errorf("%q: engine block %v, skip generated %v, skip cgo %v; want %v, %v, %v",
				c.text, cfg.HasEngine(), opts.SkipGenerated, opts.SkipCgo, c.engine, c.skipGenerated, c.cgo)
		}
	}
	var none *Config
	if opts := none.EngineOptions(); none.HasEngine() || !opts.SkipGenerated || !opts.SkipCgo {
		t.Errorf("no config: %+v", opts)
	}
}

// TestVendoredAnnotations: buf compiles config.proto against our copy of the
// annotations, and the generated Go links the one in protos. After an upgrade
// of protos, copy the file again and run buf generate.
func TestVendoredAnnotations(t *testing.T) {
	want, err := fs.ReadFile(protos.Files, "pxf/annotations.proto")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../proto/pxf/annotations.proto")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("proto/pxf/annotations.proto differs from the one in github.com/trendvidia/protos")
	}
}

func TestWarnings_Preview(t *testing.T) {
	for text, want := range map[string]int{
		"":                             0,
		`defaults { path = "." }`:      0,
		`defaults { preview = true }`:  1,
		`defaults { preview = false }`: 1, // the value of an absent field
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".caliper.pxf"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Warnings(); len(got) != want {
			t.Errorf("%q: warnings %q, want %d", text, got, want)
		}
	}
}
