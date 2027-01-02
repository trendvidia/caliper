// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/trendvidia/caliper/pkg/analysis/templates"
)

// source has one lock_violation, one blocking_under_lock, one defer_in_loop
// and one unlocked_field.
const source = `package testpkg

import (
	"os"
	"sync"
)

type T struct {
	mu sync.Mutex
	n  int
}

func (t *T) Set()     { t.mu.Lock(); defer t.mu.Unlock(); t.n++ }
func (t *T) Get() int { return t.n }

func forgets(t *T)                { t.mu.Lock(); t.n++ }
func blocks(t *T, c chan int)     { t.mu.Lock(); c <- 1; t.mu.Unlock() }
func defers(files []*os.File) {
	for _, f := range files {
		defer f.Close()
	}
}
`

// TestRun_Config: the rules and severity blocks of .caliper.pxf decide what
// is run and reported, and --rules overrides the first (#62).
func TestRun_Config(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module testpkg\n\ngo 1.23\n")
	write("code.go", source)

	const lock, block, deferred, unlocked = "lock_violation=error", "blocking_under_lock=warning", "defer_in_loop=warning", "unlocked_field=warning"
	for _, c := range []struct {
		name, config, rules string
		want                []string // kind=severity
		stderr, err         string
	}{
		{name: "no config", want: []string{lock, block, deferred}},
		{name: "disable", config: `rules { disable = ["lock_violation"] }`, want: []string{block, deferred}},
		{name: "disable the other kind of one check", config: `rules { disable = ["blocking_under_lock"] }`, want: []string{lock, deferred}},
		{name: "enable", config: `rules { enable = ["defer_in_loop"] }`, want: []string{deferred}},
		{name: "enable one kind of a check", config: `rules { enable = ["lock_violation"] }`, want: []string{lock}},
		{name: "enable both kinds of a check", config: `rules { enable = ["lock_violation", "blocking_under_lock"] }`, want: []string{lock, block}},
		{name: "enable an opt-in rule", config: `rules { enable = ["unlocked_field"] }`, want: []string{unlocked}},
		{name: "disable wins over enable", config: `rules { enable = ["defer_in_loop", "lock_violation"] disable = ["lock_violation"] }`, want: []string{deferred}},
		{name: "--rules wins over disable", config: `rules { disable = ["defer_in_loop"] }`, rules: "defer_in_loop", want: []string{deferred}},
		{name: "--rules wins over enable", config: `rules { enable = ["lock_violation"] }`, rules: "defer_in_loop", want: []string{deferred}},
		{name: "empty --rules leaves it to the config", config: `rules { enable = ["defer_in_loop"] }`, rules: " , ", want: []string{deferred}},
		{name: "severity", config: `severity = { lock_violation: "info" }`, want: []string{"lock_violation=info", block, deferred}},
		{name: "severity with --rules", config: `severity = { defer_in_loop: "error" }`, rules: "defer_in_loop", want: []string{"defer_in_loop=error"}},
		{name: "a rule it can't run", config: `rules { enable = ["resource_leak", "defer_in_loop"] }`, want: []string{deferred}, stderr: `skipping "resource_leak"`},
		{name: "nothing left", config: `rules { enable = ["resource_leak"] }`, stderr: `skipping "resource_leak"`, err: "leaves no rule to run"},
		{name: "all disabled", config: `rules { enable = ["defer_in_loop"] disable = ["defer_in_loop"] }`, err: "leaves no rule to run"},
		{name: "a setting without effect", config: `defaults { preview = false } rules { enable = ["defer_in_loop"] }`, want: []string{deferred}, stderr: "defaults.preview has no effect"},
		{name: "unknown --rules", rules: "nope", err: `"nope"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			write(".caliper.pxf", c.config)
			var stdout, stderr bytes.Buffer
			err := run([]string{"--workspace", dir, "--format", "json", "--rules", c.rules}, &stdout, &stderr)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Errorf("error %v, want one with %q", err, c.err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stderr.String(), c.stderr) || c.stderr == "" && stderr.Len() > 0 {
				t.Errorf("stderr %q, want %q", stderr.String(), c.stderr)
			}
			if c.err != "" {
				if stdout.Len() > 0 {
					t.Errorf("a failed run printed a report: %s", &stdout)
				}
				return
			}
			var findings []templates.Finding
			if err := json.Unmarshal(stdout.Bytes(), &findings); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range findings {
				got = append(got, f.Kind+"="+f.Severity)
			}
			slices.Sort(got)
			want := slices.Sorted(slices.Values(c.want))
			if !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// TestRun_ConfigEngine: the engine block decides which files are analyzed,
// and a field left out keeps its default (#65).
func TestRun_ConfigEngine(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	deferIn := func(fn string) string {
		return "package testpkg\n\nimport \"os\"\n\nfunc " + fn + "(files []*os.File) {\n\tfor _, f := range files {\n\t\tdefer f.Close()\n\t}\n}\n"
	}
	write("go.mod", "module testpkg\n\ngo 1.23\n")
	write("plain.go", deferIn("plain"))
	write("tagged.go", "//go:build integration\n\n"+deferIn("tagged"))
	write("generated.go", "// Code generated by hand. DO NOT EDIT.\n\n"+deferIn("generated"))

	for _, c := range []struct {
		config string
		want   []string
	}{
		{``, []string{"plain.go"}},
		{`engine { build_tags = ["integration"] }`, []string{"plain.go", "tagged.go"}},
		{`engine { skip_generated = false }`, []string{"generated.go", "plain.go"}},
		{`engine { skip_generated = false build_tags = ["integration"] }`, []string{"generated.go", "plain.go", "tagged.go"}},
	} {
		write(".caliper.pxf", c.config)
		var stdout, stderr bytes.Buffer
		if err := run([]string{"--workspace", dir, "--format", "json", "--rules", "defer_in_loop"}, &stdout, &stderr); err != nil {
			t.Fatal(err)
		}
		var findings []templates.Finding
		if err := json.Unmarshal(stdout.Bytes(), &findings); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range findings {
			got = append(got, filepath.Base(f.Location.File))
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%q: findings in %q, want %q", c.config, got, c.want)
		}
	}
}
