// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package analysis

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"

	"golang.org/x/tools/go/packages"
)

// CheckChanges type-checks the packages of e as they would be with the given
// contents, by file name as in [FileLocation], in place of the files on disk.
// It writes nothing, and e stays as it is.
//
// It looks at the packages that have one of the files and those that import
// them, and returns their errors. All of these are new, because a package with
// errors is not in [Engine.Packages]. It does not see code outside of e: a
// package above its directory, or a test file if Tests is not set.
func (e *Engine) CheckChanges(files map[string][]byte) ([]packages.Error, error) {
	affected := make(map[*packages.Package]bool)
	packages.Visit(e.pkgs, nil, func(p *packages.Package) { // imports first
		for _, f := range p.GoFiles {
			if _, ok := files[e.remapPath(f)]; ok {
				affected[p] = true
			}
		}
		for _, imp := range p.Imports {
			if affected[imp] {
				affected[p] = true
			}
		}
	})
	paths := make(map[string]bool)
	for _, p := range e.pkgs {
		if affected[p] {
			paths[p.PkgPath] = true
		}
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("none of the files is in a loaded package")
	}

	cfg := *e.load
	cfg.Fset = nil
	cfg.Overlay = maps.Clone(cfg.Overlay)
	if cfg.Overlay == nil {
		cfg.Overlay = make(map[string][]byte)
	}
	for name, content := range files {
		cfg.Overlay[e.loadedPath(name)] = content
	}
	pkgs, err := packages.Load(&cfg, slices.Sorted(maps.Keys(paths))...)
	if err != nil {
		return nil, err
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("the changed packages were not found")
	}
	valid, failed := splitLoaded(pkgs)
	var errs []packages.Error
	for _, p := range failed {
		for _, err := range p.Errors {
			err.Pos = e.remapPath(err.Pos) // it starts with the path
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 && len(valid) != len(pkgs) {
		return nil, fmt.Errorf("the changed packages could not be loaded")
	}
	return errs, nil
}

// loadedPath is the inverse of remapPath.
func (e *Engine) loadedPath(path string) string {
	if e.opts.pathRemap == nil {
		return path
	}
	rel, err := filepath.Rel(e.opts.pathRemap.to, path)
	if err != nil || !filepath.IsLocal(rel) {
		return path
	}
	return filepath.Join(e.opts.pathRemap.from, rel)
}
