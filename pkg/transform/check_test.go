// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package transform

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/trendvidia/caliper/pkg/analysis"
)

// project writes the files of a module testpkg and loads it.
func project(t *testing.T, files map[string]string) (*analysis.Engine, string) {
	t.Helper()
	dir := t.TempDir()
	files = maps.Clone(files)
	files["go.mod"] = "module testpkg\n\ngo 1.23\n"
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	engine, err := analysis.NewEngine(dir)
	if err != nil {
		t.Fatal(err)
	}
	return engine, dir
}

func rewriter(t *testing.T, engine *analysis.Engine, match, replace string) *Rewriter {
	t.Helper()
	rw, err := NewRewriter(engine, match, replace)
	if err != nil {
		t.Fatal(err)
	}
	return rw
}

// wantRefused checks that apply wrote nothing because of an error with text.
func wantRefused(t *testing.T, dir string, files map[string]string, apply func() (*Result, error), text string) {
	t.Helper()
	result, err := apply()
	var compile *CompileError
	if !errors.As(err, &compile) || !strings.Contains(err.Error(), text) {
		t.Fatalf("error %v, want a CompileError with %q", err, text)
	}
	for _, c := range result.Changes {
		if c.Applied {
			t.Errorf("reported as applied: %+v", c)
		}
	}
	for name, before := range files {
		if got := readFile(t, filepath.Join(dir, name)); got != before {
			t.Errorf("%s was written:\n%s", name, got)
		}
	}
}

// TestApply_Refuses: a result that does not compile is not written, not even
// the files that are good (#93).
func TestApply_Refuses(t *testing.T) {
	files := map[string]string{
		"a.go": "package testpkg\n\ntype A struct{}\n\nfunc (A) Do()  {}\nfunc (A) Run() {}\n\nfunc useA(a A) { a.Do() }\n",
		"b.go": "package testpkg\n\ntype B struct{}\n\nfunc (B) Do() {}\n\nfunc useB(b B) { b.Do() }\n",
	}
	engine, dir := project(t, files)
	rw := rewriter(t, engine, "$x.Do()", "$x.Run()")

	preview, err := rw.Preview()
	if err != nil || len(preview.CompileErrors) != 1 || !strings.Contains(preview.CompileErrors[0], "b.Run undefined") {
		t.Fatalf("preview: %v, errors %v", err, preview.CompileErrors)
	}
	wantRefused(t, dir, files, rw.Apply, "b.Run undefined")

	rw.AllowErrors = true
	result, err := rw.Apply()
	if err != nil || len(result.CompileErrors) != 1 || !result.Changes[0].Applied {
		t.Fatalf("AllowErrors: %v, %+v", err, result)
	}
	for name := range files {
		if got := readFile(t, filepath.Join(dir, name)); !strings.Contains(got, ".Run() }") {
			t.Errorf("%s was not written:\n%s", name, got)
		}
	}
}

// TestApply_RefusesForImporter: a change is refused for what it breaks in a
// package that imports the changed one.
func TestApply_RefusesForImporter(t *testing.T) {
	files := map[string]string{
		"p/p.go":   "package p\n\nfunc F() int { return one() }\n\nfunc one() int { return 1 }\n\nvar V = int(1)\n",
		"q/q.go":   "package q\n\nimport \"testpkg/p\"\n\nvar W int = p.V\n",
		"r/r.go":   "package r\n\nvar Other = 1\n",
		"p/doc.go": "package p\n",
	}
	engine, dir := project(t, files)
	wantRefused(t, dir, files, rewriter(t, engine, "int(1)", "int8(1)").Apply, "q.go:5")
}

// TestPreview_LeavesEngine: a preview changes nothing in the engine, which is
// used again, and shows what Apply then writes.
func TestPreview_LeavesEngine(t *testing.T) {
	// []int is a node that the two replacements share
	src := "package testpkg\n\nfunc one(v ...any) any { return v }\n\n// two is kept.\nfunc two() {\n\tdefer one(1)\n\tone(one(2))\n}\n"
	engine, dir := project(t, map[string]string{"a.go": src})
	am := NewAPIMigration(engine, []MigrationRule{{Old: "one($x)", New: "one($x, []int{3})"}, {Old: "one($x, $y)", New: "one($y, $x)"}}, false)
	var diffs []string
	for range 2 {
		result, err := am.Preview()
		if err != nil || len(result.CompileErrors) > 0 || len(result.Changes) != 4 {
			t.Fatalf("%v, %+v", err, result)
		}
		diffs = append(diffs, result.UnifiedDiff(3)[0].Diff)
	}
	result, err := am.Apply()
	if err != nil {
		t.Fatal(err)
	}
	diffs = append(diffs, result.UnifiedDiff(3)[0].Diff)
	if diffs[0] != diffs[1] || diffs[0] != diffs[2] {
		t.Errorf("previews and apply differ:\n%s\n%s\n%s", diffs[0], diffs[1], diffs[2])
	}
	got := readFile(t, filepath.Join(dir, "a.go"))
	for _, want := range []string{"\tdefer one([]int{3}, 1)\n", "\tone([]int{3}, one(2))\n", "// two is kept.\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
		if line := "+" + strings.TrimSuffix(want, "\n"); !strings.HasPrefix(want, "//") && !strings.Contains(diffs[0], line) {
			t.Errorf("no %q in the diff\n%s", line, diffs[0])
		}
	}
}

// TestMigration_Imports: the imports are right before the check, so a
// migration to another package is not refused.
func TestMigration_Imports(t *testing.T) {
	engine, dir := project(t, map[string]string{"a.go": "package testpkg\n\nimport \"io/ioutil\"\n\nfunc f() { _, _ = ioutil.ReadFile(\"a\") }\n"})
	rules := []MigrationRule{{Old: "ioutil.ReadFile($f)", New: "os.ReadFile($f)"}}
	if _, err := NewAPIMigration(engine, rules, true).Apply(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(dir, "a.go")); !strings.Contains(got, "import \"os\"") || strings.Contains(got, "ioutil") {
		t.Errorf("%s", got)
	}
}

// TestCleanup_Variable: the resource is closed and not the error, whatever
// order the bindings are in (#87), and one that is closed is not closed again
// (#103).
func TestCleanup_Variable(t *testing.T) {
	src := "package testpkg\n\nimport \"os\"\n\ntype s struct{ f *os.File }\n\nfunc open(name string) error {\n\tf, err := os.Open(name)\n\tif err != nil {\n\t\treturn err\n\t}\n\t_ = f.Name()\n\treturn nil\n}\n\nfunc closed(name string) error {\n\tf, err := os.Open(name)\n\tif err != nil {\n\t\treturn err\n\t}\n\tdefer f.Close()\n\treturn nil\n}\n\nfunc (s *s) open(name string) (err error) {\n\ts.f, err = os.Open(name)\n\treturn err\n}\n"
	engine, dir := project(t, map[string]string{"a.go": src})
	for acquire, want := range map[string]string{
		"$f, $err := os.Open($name)": "defer f.Close()",
		"$f, $err = os.Open($name)":  "", // kept in a field, for longer than the function
	} {
		ci, err := NewCleanupInserter(engine, acquire, "Close", "")
		if err != nil {
			t.Fatal(err)
		}
		for range 6 {
			result, err := ci.Preview()
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, c := range result.Changes {
				got = append(got, c.After)
			}
			if strings.Join(got, ",") != want || len(result.CompileErrors) > 0 {
				t.Fatalf("%s: %q, want %q; errors %v", acquire, got, want, result.CompileErrors)
			}
		}
	}
	ci, _ := NewCleanupInserter(engine, "$f, $err := os.Open($name)", "Shut", "")
	if _, err := ci.Apply(); err == nil || !strings.Contains(err.Error(), "has a method Shut") {
		t.Errorf("error %v for a method that a file does not have", err)
	}
	if got := readFile(t, filepath.Join(dir, "a.go")); got != src {
		t.Errorf("changed to %s", got)
	}
}

// TestWriteEdits_PutsBack: if a file cannot be written, the ones before it are
// as they were.
func TestWriteEdits_PutsBack(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "a.go")
	if err := os.WriteFile(good, []byte("before"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := writeEdits([]edit{{good, []byte("before"), []byte("after")}, {filepath.Join(dir, "none", "b.go"), nil, []byte("x")}})
	if err == nil {
		t.Fatal("no error")
	}
	if got := readFile(t, good); got != "before" {
		t.Errorf("the first file holds %q", got)
	}
}
