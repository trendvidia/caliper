// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package config

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"

	"github.com/trendvidia/protowire-go/encoding/pxf"
	"google.golang.org/protobuf/proto"

	"github.com/trendvidia/caliper/pkg/analysis"
	pb "github.com/trendvidia/caliper/pkg/caliperpb"
)

// Config wraps the protobuf config message with convenience methods.
type Config struct {
	pb  *pb.Config
	dir string // of the file it was read from, "" if there was none

	warnings []string
}

// Load reads .caliper.pxf from the given directory or any parent
// directory, returning a zero Config if no file is found.
func Load(dir string) (*Config, error) {
	path := findConfigFile(dir)
	if path == "" {
		return &Config{pb: &pb.Config{}}, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var msg pb.Config
	// UnmarshalFull, because Unmarshal does not apply (pxf.default)
	set, err := pxf.UnmarshalFull(data, &msg)
	if err != nil {
		return nil, err
	}
	cfg := &Config{pb: &msg, dir: filepath.Dir(path)}
	if set.IsSet("defaults.preview") {
		cfg.warnings = append(cfg.warnings, path+": defaults.preview has no effect. "+
			"A transform writes only when the call says \"preview\": false. Delete the line.")
	}
	return cfg, nil
}

// findConfigFile walks up from dir looking for .caliper.pxf.
func findConfigFile(dir string) string {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}

	for {
		path := filepath.Join(dir, ".caliper.pxf")
		if _, err := os.Stat(path); err == nil {
			return path
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

// SeverityFor returns the configured severity for a rule kind,
// falling back to the provided default.
func (c *Config) SeverityFor(kind, defaultSeverity string) string {
	if c == nil || c.pb == nil || len(c.pb.Severity) == 0 {
		return defaultSeverity
	}
	if s, ok := c.pb.Severity[kind]; ok {
		return s
	}
	return defaultSeverity
}

// RuleEnabled reports whether a rule is active given the enable/disable lists.
func (c *Config) RuleEnabled(name string) bool {
	if c == nil || c.pb == nil {
		return true
	}

	rules := c.pb.Rules
	if rules == nil {
		return true
	}

	// If enable list is set, rule must be in it.
	if len(rules.Enable) > 0 {
		found := false
		for _, r := range rules.Enable {
			if r == name {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Check disable list.
	for _, r := range rules.Disable {
		if r == name {
			return false
		}
	}
	return true
}

// EnabledRules returns the rules.enable list, empty when every rule is active.
func (c *Config) EnabledRules() []string {
	if c == nil {
		return nil
	}
	return c.pb.GetRules().GetEnable()
}

// Hash identifies what the config says, for keying results made under it.
func (c *Config) Hash() string {
	if c == nil {
		return ""
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(c.pb)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// DefaultPath returns the configured default path, or "." if not set.
func (c *Config) DefaultPath() string {
	if c != nil && c.pb != nil && c.pb.Defaults != nil && c.pb.Defaults.Path != "" {
		return c.pb.Defaults.Path
	}
	return "."
}

// HasEngine reports whether the config has an engine block.
func (c *Config) HasEngine() bool {
	return c != nil && c.pb.GetEngine() != nil
}

// EngineOptions returns the options to load packages with.
func (c *Config) EngineOptions() analysis.EngineOptions {
	return analysis.EngineOptions{
		SkipGenerated: c.SkipGenerated(),
		SkipCgo:       c.SkipCgo(),
		BuildTags:     c.BuildTags(),
	}
}

// SkipGenerated returns the configured value, defaulting to true.
func (c *Config) SkipGenerated() bool {
	if c != nil && c.pb != nil && c.pb.Engine != nil {
		return c.pb.Engine.SkipGenerated
	}
	return true
}

// SkipCgo returns the configured value, defaulting to true.
func (c *Config) SkipCgo() bool {
	if c != nil && c.pb != nil && c.pb.Engine != nil {
		return c.pb.Engine.SkipCgo
	}
	return true
}

// BuildTags returns the configured build tags.
func (c *Config) BuildTags() []string {
	if c != nil && c.pb != nil && c.pb.Engine != nil {
		return c.pb.Engine.BuildTags
	}
	return nil
}

// MaxCacheEntries returns the configured cache size.
func (c *Config) MaxCacheEntries() int {
	if c != nil && c.pb != nil && c.pb.Engine != nil {
		return int(c.pb.Engine.MaxCacheEntries)
	}
	return 0
}

// Infallible returns the project-local infallibility allowlist extension,
// or nil if none is configured. Used by the find_unchecked_error analyzer
// at startup to extend its hardcoded stdlib allowlist with user APIs.
func (c *Config) Infallible() *pb.Infallible {
	if c == nil || c.pb == nil {
		return nil
	}
	return c.pb.Infallible
}

// Dir returns the directory of the file the config was read from, or "" if no
// file was found. Relative paths in the config start there.
func (c *Config) Dir() string {
	if c == nil {
		return ""
	}
	return c.dir
}

// Warnings returns what in the config file is accepted but does nothing.
func (c *Config) Warnings() []string {
	if c == nil {
		return nil
	}
	return c.warnings
}

// HasPatterns reports whether the config lists .gcl pattern files.
func (c *Config) HasPatterns() bool {
	return c != nil && len(c.pb.GetPatterns()) > 0
}

// GCLPatterns returns the configured .gcl pattern file paths, resolved
// relative to the given base directory. Supports glob patterns.
func (c *Config) GCLPatterns(baseDir string) []string {
	if c == nil || c.pb == nil || len(c.pb.Patterns) == 0 {
		return nil
	}
	var results []string
	for _, pattern := range c.pb.Patterns {
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(baseDir, pattern)
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		results = append(results, matches...)
	}
	return results
}
