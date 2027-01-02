// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package transform

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/printer"
	"maps"
	"os"
	"slices"
	"strings"

	"golang.org/x/tools/imports"

	"github.com/trendvidia/caliper/pkg/analysis"
)

// edit is a file before and after a transformation. Each transformation makes
// all its edits in memory, and finish checks them and writes them (#93).
type edit struct {
	file          string
	before, after []byte
}

// CompileError is the error of a transformation that wrote nothing, because
// its result does not compile.
type CompileError struct {
	Errors []string
}

func (e *CompileError) Error() string {
	return "the changed code does not compile: " + strings.Join(e.Errors, "; ")
}

// finish completes result: it checks that the edits compile and, unless this
// is a preview, writes them.
func finish(engine *analysis.Engine, result *Result, allowErrors bool) (*Result, error) {
	result.Files, result.Total = len(result.edits), len(result.Changes)
	if len(result.edits) == 0 {
		return result, nil
	}

	files := make(map[string][]byte)
	for _, e := range result.edits {
		files[e.file] = e.after
	}
	errs, err := engine.CheckChanges(files)
	if err != nil {
		return nil, fmt.Errorf("checking that the changed code compiles: %w", err)
	}
	for _, e := range errs {
		result.CompileErrors = append(result.CompileErrors, e.Error())
	}
	if result.Preview {
		return result, nil
	}
	if len(errs) > 0 && !allowErrors {
		return result, &CompileError{Errors: result.CompileErrors}
	}
	if err := writeEdits(result.edits); err != nil {
		return nil, err
	}
	for i := range result.Changes {
		result.Changes[i].Applied = true
	}
	return result, nil
}

// writeEdits writes all edits, or none: if one fails, it puts back the files
// before it.
func writeEdits(edits []edit) error {
	for i, e := range edits {
		err := os.WriteFile(e.file, e.after, 0o644)
		if err == nil {
			continue
		}
		err = fmt.Errorf("writing %s: %w", e.file, err)
		for _, done := range edits[:i] {
			if undoErr := os.WriteFile(done.file, done.before, 0o644); undoErr != nil {
				err = fmt.Errorf("%w; and %s stays changed: %w", err, done.file, undoErr)
			}
		}
		return err
	}
	return nil
}

// printFiles returns the edits that make the files on disk what their syntax
// now is, in the format of gofmt.
func printFiles(engine *analysis.Engine, files map[string]*ast.File) ([]edit, error) {
	var edits []edit
	for _, name := range slices.Sorted(maps.Keys(files)) {
		before, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := printer.Fprint(&buf, engine.Fset(), files[name]); err != nil {
			return nil, fmt.Errorf("printing %s: %w", name, err)
		}
		after, err := format.Source(buf.Bytes())
		if err != nil {
			after = buf.Bytes() // it does not parse, which the check reports
		}
		edits = append(edits, edit{name, before, after})
	}
	return edits, nil
}

// fixImports adds the imports that src misses, removes those it does not use,
// and formats it. It returns src as it is if it does not parse.
func fixImports(file string, src []byte) []byte {
	fixed, err := imports.Process(file, src, &imports.Options{Comments: true, TabIndent: true, TabWidth: 8})
	if err != nil {
		return src
	}
	return fixed
}
