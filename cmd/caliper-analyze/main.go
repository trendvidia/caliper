// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

// Command caliper-analyze is the single-shot CLI counterpart to caliper-mcp.
//
// Where caliper-mcp is a long-lived stdio JSON-RPC server intended for
// LLM-driven interactive use, caliper-analyze runs a curated set of
// analyzers once against a Go module and prints SARIF v2.1.0 to stdout.
// It exists for non-LLM consumers — CI gates (Steward's ADR-007 SARIF
// adapter), reviewdog, GitHub Code Scanning uploads — where MCP's
// session model adds protocol overhead with no benefit.
//
// Usage:
//
//	caliper-analyze \
//	  --workspace ./path/to/module \
//	  --rules nil_deref,race_condition,sql_injection \
//	  --format sarif \
//	  > findings.sarif
//
// `--workspace` defaults to the current working directory.
// `--rules` defaults to what the project's config enables, or else to
// templates.DefaultKinds (the curated PR rule set). unlocked_field is not in
// that set, and runs only when named here or in the config.
// `--format` defaults to "sarif"; "json" emits the raw []templates.Finding.
//
// The workspace must be a buildable Go module (go.mod plus sources). The
// project's `.caliper.pxf` (walked up from --workspace) is honored —
// its severity overrides, its rules block (unless --rules is given), its
// engine block, and its infallible-method allowlists.
//
// Exit codes:
//
//	0 — analysis ran to completion. Findings are reported in stdout;
//	    presence of findings does NOT influence exit. Caller decides
//	    what's blocking based on severity / count.
//	1 — fatal error (couldn't load packages, bad flags, write error).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/trendvidia/caliper/pkg/analysis"
	"github.com/trendvidia/caliper/pkg/analysis/templates"
	"github.com/trendvidia/caliper/pkg/config"
)

// Version is the release identifier stamped into SARIF output's
// runs[].tool.driver.version. Set at build time via:
//
//	go build -ldflags "-X main.Version=v1.2.3" ./cmd/caliper-analyze
//
// When unset, resolveVersion() falls back to VCS-revision metadata
// (matching cmd/caliper-mcp's convention).
var Version = ""

func resolveVersion() string {
	if Version != "" {
		return Version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	var rev, dirty string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			if len(s.Value) >= 7 {
				rev = s.Value[:7]
			} else {
				rev = s.Value
			}
		case "vcs.modified":
			if s.Value == "true" {
				dirty = "-dirty"
			}
		}
	}
	if rev != "" {
		return "dev-" + rev + dirty
	}
	// No VCS metadata means this was not built from a working tree.
	// `go install pkg@version` is the case that matters: it builds from
	// the module cache and stamps the exact released version here.
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	return "dev"
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "caliper-analyze: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("caliper-analyze", flag.ContinueOnError)
	flags.SetOutput(stderr)
	workspace := flags.String("workspace", ".", "Path to the Go module to analyze (must contain go.mod)")
	rulesFlag := flags.String("rules", "", "Comma-separated rule kinds to run (default: the rules .caliper.pxf enables, or all PR-default rules)")
	format := flags.String("format", "sarif", `Output format: "sarif" or "json"`)
	versionFlag := flags.Bool("version", false, "Print version and exit")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if *versionFlag {
		_, err := fmt.Fprintln(stdout, resolveVersion())
		return err
	}

	// Project-local .caliper.pxf is walked up from the workspace path —
	// same resolution the MCP server uses (pkg/mcp/engine.go:88).
	cfg, err := config.Load(*workspace)
	if err != nil {
		return fmt.Errorf("load .caliper.pxf: %w", err)
	}
	for _, w := range cfg.Warnings() {
		_, _ = fmt.Fprintf(stderr, "caliper-analyze: %s\n", w)
	}
	rules, err := resolveRules(*rulesFlag)
	if err != nil {
		return err
	}
	fromConfig := len(rules) == 0
	if fromConfig {
		var skipped []string
		rules, skipped = configRules(cfg)
		for _, kind := range skipped {
			_, _ = fmt.Fprintf(stderr, "caliper-analyze: skipping %q from rules.enable in .caliper.pxf: unknown, or needs arguments\n", kind)
		}
		if len(rules) == 0 {
			return errors.New("the rules block in .caliper.pxf leaves no rule to run")
		}
	}
	state := templates.NewInfallibleState(cfg.Infallible())

	engine, err := analysis.NewEngineWithOptions(*workspace, cfg.EngineOptions(), "./...")
	if err != nil {
		return fmt.Errorf("load packages from %q: %w", *workspace, err)
	}

	var findings []templates.Finding
	for _, kind := range rules {
		for _, f := range templates.RunTemplateWithConfig(engine, templates.ByKind(kind), state) {
			// one template can report kinds the config treats differently
			if fromConfig && !cfg.RuleEnabled(f.Kind) {
				continue
			}
			f.Severity = cfg.SeverityFor(f.Kind, f.Severity)
			findings = append(findings, f)
		}
	}

	switch *format {
	case "sarif":
		out, err := templates.RenderSARIF(findings, resolveVersion())
		if err != nil {
			return fmt.Errorf("render sarif: %w", err)
		}
		_, err = stdout.Write(append(out, '\n'))
		return err
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(findings)
	default:
		return fmt.Errorf("unknown --format %q (want sarif or json)", *format)
	}
}

// resolveRules parses --rules into a validated kind list. Empty input
// yields none: the config decides. Unknown kinds —
// or kinds that ByKind cannot construct without params (resource_leak)
// — produce a flag error so the operator notices typos at startup
// instead of silently getting an empty findings list.
func resolveRules(input string) ([]string, error) {
	if strings.TrimSpace(input) == "" {
		return nil, nil
	}
	var out []string
	for _, raw := range strings.Split(input, ",") {
		k := strings.TrimSpace(raw)
		if k == "" {
			continue
		}
		if templates.ByKind(k) == nil {
			return nil, fmt.Errorf("unknown or unconstructible rule kind %q", k)
		}
		out = append(out, k)
	}
	return out, nil
}

// configRules returns the kinds to run when --rules names none: the config's
// enable list or else the PR-default set, without what the config disables.
// skipped holds the enabled kinds that can't be run from here.
func configRules(cfg *config.Config) (rules, skipped []string) {
	kinds := cfg.EnabledRules()
	if len(kinds) == 0 {
		// lock_violation's template reports blocking_under_lock too, which
		// has to go on when only lock_violation is disabled
		kinds = append(slices.Clone(templates.DefaultKinds), "blocking_under_lock")
	}
	seen := make(map[string]bool)
	for _, kind := range kinds {
		tmpl := templates.ByKind(kind)
		if tmpl == nil {
			skipped = append(skipped, kind)
			continue
		}
		if cfg.RuleEnabled(kind) && !seen[tmpl.Name()] {
			seen[tmpl.Name()] = true
			rules = append(rules, kind)
		}
	}
	return rules, skipped
}
