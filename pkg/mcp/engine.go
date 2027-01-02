// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/trendvidia/caliper/pkg/analysis"
	"github.com/trendvidia/caliper/pkg/analysis/templates"
	"github.com/trendvidia/caliper/pkg/config"
)

// Engine plumbing: defaultPath, getEngine, getEngineWithProgress,
// projectConfig, engineOptions, runTemplate, invalidateEngine.

// defaultPath returns the given path or the configured default.
func (s *Server) defaultPath(path string) string {
	if path != "" {
		return path
	}
	return s.cfg.DefaultPath()
}

// getEngine returns a cached engine for the given path, creating one on cache
// miss or when the source has changed since the cached one was loaded. It
// holds the packages under path and no others, also when it comes from the
// engine of a parent directory (#67).
//
// The returned release function MUST be called (typically via defer) once
// the caller is done using the engine. The returned mutex is held across
// the engine's lifetime in this call, serializing concurrent tool calls
// on the same codebase. This is required because go/types maps embedded
// in the engine are not safe for concurrent reads.
//
// On error, release is a no-op closure (still safe to defer).
func (s *Server) getEngine(path string) (*analysis.Engine, func(), error) {
	return s.getEngineWithProgress(path, nil)
}

// getEngineWithProgress is like getEngine but sends progress notifications
// during package loading when a progress token is present.
func (s *Server) getEngineWithProgress(path string, prog *progress) (*analysis.Engine, func(), error) {
	noop := func() {}

	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, noop, fmt.Errorf("resolving path: %w", err)
	}

	opts := s.engineOptions(absPath)
	var unlock func()
	var source string
	for shared := true; ; {
		var key string
		key, unlock = s.cache.lock(absPath, shared)
		// From here on, on any error path, unlock() must be called before
		// returning. On the success path, ownership of unlock transfers to
		// the caller, who is responsible for calling it once analysis is done.

		// Taken before the load, so that an edit made during it is seen by
		// the next call. Other options call for another load too.
		source = fmt.Sprintf("%s %+v", sourceFingerprint(key), opts)
		eng, loadedAt := s.cache.get(key)
		if eng != nil && loadedAt == source {
			if key == absPath {
				return eng, unlock, nil
			}
			if sub := s.cache.under(key, absPath); sub != nil {
				return sub, unlock, nil
			}
			// The parent's load left the path out: a nested module or
			// testdata, say, or a package with errors. Load it on its own.
			unlock()
			shared = false
			continue
		}
		s.cache.invalidate(key)
		if key == absPath {
			break
		}
		// The parent's engine is out of date, or was evicted while we waited.
		// Start again under absPath's own lock.
		unlock()
	}

	if prog != nil {
		prog.send(0, 3, "Loading packages...")
	}

	eng, err := analysis.NewEngineWithOptions(absPath, opts)
	if err != nil {
		unlock()
		return nil, noop, err
	}

	if prog != nil {
		prog.send(1, 3, "Packages loaded")
	}

	s.cache.put(absPath, eng, source)
	return eng, unlock, nil
}

// projectConfig returns the config for the given analysis path, found by
// walking up from it. One that can't be read must not stop the analysis, so
// the server's own, loaded where it was started, stands in.
//
// It is read on every call: an engine outlives an edit to the config.
func (s *Server) projectConfig(path string) *config.Config {
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "caliper: load project config from %s: %v\n", path, err)
		return s.cfg
	}
	return cfg
}

// engineOptions returns the options to load path with: from the engine block
// of its project's config, or the server's own if it has none.
func (s *Server) engineOptions(path string) analysis.EngineOptions {
	if cfg := s.projectConfig(path); cfg.HasEngine() {
		return cfg.EngineOptions()
	}
	return s.cfg.EngineOptions()
}

// runTemplate runs tmpl against engine under the config for path: its
// infallible block, or the server's own if it has none, and its severities.
func (s *Server) runTemplate(path string, engine *analysis.Engine, tmpl templates.Template) []templates.Finding {
	inf := s.projectConfig(path).Infallible()
	if inf == nil {
		inf = s.cfg.Infallible()
	}
	findings := templates.RunTemplateWithConfig(engine, tmpl, templates.NewInfallibleState(inf))
	return s.applySeverityOverrides(path, findings)
}

// invalidateEngine removes the cached engine for the given path.
// Must be called after transforms that modify files on disk.
func (s *Server) invalidateEngine(path string) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	s.cache.invalidate(absPath)
}
