// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"fmt"
	"go/ast"
	"go/types"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/tools/go/packages"

	"github.com/trendvidia/caliper/pkg/analysis"
	"github.com/trendvidia/caliper/pkg/analysis/templates"
	"github.com/trendvidia/caliper/pkg/config"
)

// Engine plumbing: defaultPath, scope, getEngine, getEngineWithProgress,
// loadEngine, projectConfig, engineOptions, runTemplate, invalidateEngine.

// defaultPath returns the given path or the configured default. A directory
// stands for everything below it, so dir/... is dir.
func (s *Server) defaultPath(path string) string {
	if path == "" {
		path = s.cfg.DefaultPath()
	}
	if filepath.Base(path) == "..." {
		path = filepath.Dir(path)
	}
	return path
}

// scope is the engine for the path of a call, and what of its answer the path
// asks for. A file is analyzed with its whole directory, because what is true
// of it depends on the code around it, and only what is in it is reported
// (#73).
//
// Walk and FuncNodes visit the file alone. An analysis that is given Engine
// itself sees everything, and its results have to go through has.
type scope struct {
	*analysis.Engine
	file  *ast.File       // nil if the path is a directory
	names map[string]bool // what file is called in results
}

// has reports whether a result located in the named file is asked for.
func (sc *scope) has(name string) bool {
	return sc.file == nil || sc.names[name]
}

// findings returns those that are asked for.
func (sc *scope) findings(all []templates.Finding) []templates.Finding {
	return slices.DeleteFunc(all, func(f templates.Finding) bool { return !sc.has(f.Location.File) })
}

// Walk is [analysis.Engine.Walk] within the scope.
func (sc *scope) Walk(fn analysis.WalkFunc) {
	sc.Engine.Walk(func(pkg *packages.Package, file *ast.File, node ast.Node, info *types.Info) bool {
		return (sc.file == nil || sc.file == file) && fn(pkg, file, node, info)
	})
}

// FuncNodes is [analysis.Engine.FuncNodes] within the scope.
func (sc *scope) FuncNodes() []*analysis.FuncContext {
	return slices.DeleteFunc(sc.Engine.FuncNodes(), func(fc *analysis.FuncContext) bool {
		return sc.file != nil && sc.file != fc.File
	})
}

// fileScope narrows engine to the file at absPath.
func fileScope(engine *analysis.Engine, absPath string) (*scope, error) {
	sc := &scope{Engine: engine, names: make(map[string]bool)}
	find := func(pkgs []*packages.Package) *packages.Package {
		for _, pkg := range pkgs {
			for _, f := range pkg.Syntax {
				// A //line comment renames what follows it, so never this.
				if engine.LocationOf(f.FileStart).File == absPath {
					sc.file = f
					return pkg
				}
			}
		}
		return nil
	}
	if find(engine.Packages()) == nil {
		if pkg := find(engine.Failed()); pkg != nil {
			return nil, fmt.Errorf("the package of %s has errors: %v", absPath, pkg.Errors[0])
		}
		return nil, fmt.Errorf("%s is not analyzed: test files and files that a build constraint excludes are not loaded. Pass another .go file or a directory", absPath)
	}
	// Results name the file as its //line comments do.
	sc.names[absPath] = true
	skipped := true
	sc.Walk(func(_ *packages.Package, _ *ast.File, node ast.Node, _ *types.Info) bool {
		skipped = false
		if node.Pos().IsValid() {
			sc.names[engine.LocationOf(node.Pos()).File] = true
		}
		return true
	})
	if skipped {
		return nil, fmt.Errorf("%s is not analyzed: it is generated or imports \"C\", and the engine block of .caliper.pxf skips such files", absPath)
	}
	return sc, nil
}

// getEngine returns the engine for the given path, a directory or a .go file,
// loaded or from the cache; see loadEngine.
//
// The returned release function MUST be called (typically via defer) once
// the caller is done using the engine. The returned mutex is held across
// the engine's lifetime in this call, serializing concurrent tool calls
// on the same codebase. This is required because go/types maps embedded
// in the engine are not safe for concurrent reads.
//
// On error, release is a no-op closure (still safe to defer).
func (s *Server) getEngine(path string) (*scope, func(), error) {
	return s.getEngineWithProgress(path, nil)
}

// getEngineWithProgress is like getEngine but sends progress notifications
// during package loading when a progress token is present.
func (s *Server) getEngineWithProgress(path string, prog *progress) (*scope, func(), error) {
	noop := func() {}

	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, noop, fmt.Errorf("resolving path: %w", err)
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return nil, noop, err
	}
	if info.IsDir() {
		engine, release, err := s.loadEngine(absPath, prog)
		return &scope{Engine: engine}, release, err
	}
	if filepath.Ext(absPath) != ".go" {
		return nil, noop, fmt.Errorf("%s is not a Go file. Pass a .go file or a directory", absPath)
	}
	engine, release, err := s.loadEngine(filepath.Dir(absPath), prog)
	if err != nil {
		return nil, release, err
	}
	sc, err := fileScope(engine, absPath)
	if err != nil {
		release()
		return nil, noop, err
	}
	return sc, release, nil
}

// loadEngine returns a cached engine for the directory absPath, creating one
// on cache miss or when the source has changed since the cached one was
// loaded. It holds the packages under absPath and no others, also when it
// comes from the engine of a parent directory (#67). The release function is
// as for getEngine.
func (s *Server) loadEngine(absPath string, prog *progress) (*analysis.Engine, func(), error) {
	noop := func() {}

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
func (s *Server) runTemplate(path string, engine *scope, tmpl templates.Template) []templates.Finding {
	inf := s.projectConfig(path).Infallible()
	if inf == nil {
		inf = s.cfg.Infallible()
	}
	findings := engine.findings(templates.RunTemplateWithConfig(engine.Engine, tmpl, templates.NewInfallibleState(inf)))
	return s.applySeverityOverrides(path, findings)
}

// invalidateEngine removes the cached engine for the given path.
// Must be called after transforms that modify files on disk.
func (s *Server) invalidateEngine(path string) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	if filepath.Ext(absPath) == ".go" {
		s.cache.invalidate(filepath.Dir(absPath)) // a file is analyzed with its directory
	}
	s.cache.invalidate(absPath)
}
