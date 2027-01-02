// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

// Command measure plants known bugs in real modules and counts which of them
// the tools of caliper-mcp find (#94).
//
//	go run ./internal/measure [-v] [-tool find_nil_deref] [-n 15]
//
// For each way to plant a bug it takes up to n functions of each module,
// changes one place in each, and leaves out those that then do not compile. It
// asks the built server about the module before and after. A bug is found if
// the tool has a new finding in its function. New findings elsewhere, and the
// findings in the code as it was published, are counted too: -v prints them,
// for a person to judge.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
	"golang.org/x/sync/errgroup"
	"golang.org/x/tools/go/packages"
)

// modules are the code to measure on. They are pinned, and public.
var modules = []string{
	"github.com/mark3labs/mcp-go@v1.7.0",
	"github.com/jackc/pgx/v5@v5.12.0",
	"github.com/godbus/dbus/v5@v5.2.2",
	"github.com/aws/smithy-go@v1.28.7",
	"github.com/klauspost/compress@v1.19.1",
	"golang.org/x/mod@v0.43.0",
}

var (
	verbose = flag.Bool("v", false, "print each missed bug and each finding outside the planted ones")
	only    = flag.String("tool", "", "measure this tool only")
	limit   = flag.Int("n", 15, "bugs to plant per kind and module")
)

// count is what a tool did with the bugs of one kind.
type count struct {
	planted   int
	found     int // reported, and not before the bug was planted
	already   int // planted functions that the tool reported before
	elsewhere int // new findings in other functions
	before    int // findings in the published code
}

func main() {
	log.SetFlags(0)
	flag.Parse()
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	work, err := os.MkdirTemp("", "caliper-measure-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	server := filepath.Join(work, "caliper-mcp")
	if out, err := exec.Command("go", "build", "-o", server, "./cmd/caliper-mcp").CombinedOutput(); err != nil {
		return fmt.Errorf("building the server: %w\n%s", err, out)
	}
	counts := make([][]count, 2*len(modules))
	var group errgroup.Group
	group.SetLimit(4) // each has a server and a compiler
	// The taint tool takes as long as all others together, so it goes beside
	// them, and first.
	for i := range counts {
		taint, module := i < len(modules), modules[i%len(modules)]
		counts[i] = make([]count, len(kinds))
		group.Go(func() error {
			dir := filepath.Join(work, fmt.Sprint(i))
			if err := measure(server, dir, module, counts[i], func(k kind) bool {
				return (*only == "" || *only == k.tool) && (k.tool == "find_taint_flow") == taint
			}); err != nil {
				return fmt.Errorf("%s: %w", module, err)
			}
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return err
	}
	total := make([]count, len(kinds))
	for _, c := range counts {
		for i := range total {
			total[i].planted += c[i].planted
			total[i].found += c[i].found
			total[i].already += c[i].already
			total[i].elsewhere += c[i].elsewhere
			total[i].before += c[i].before
		}
	}
	fmt.Printf("%-22s %-38s %8s %6s %8s %10s %7s\n", "tool", "planted bug", "planted", "found", "already", "elsewhere", "before")
	for i, k := range kinds {
		if *only == "" || *only == k.tool {
			c := total[i]
			fmt.Printf("%-22s %-38s %8d %6d %8d %10d %7d\n", k.tool, k.name, c.planted, c.found, c.already, c.elsewhere, c.before)
		}
	}
	return nil
}

// measure adds the counts of one module to total, for the kinds to run.
func measure(server, work, module string, total []count, run func(kind) bool) error {
	if !slices.ContainsFunc(kinds, run) {
		return nil
	}
	out, err := exec.Command("go", "mod", "download", "-json", module).Output()
	if err != nil {
		return fmt.Errorf("downloading: %w", err)
	}
	var info struct{ Dir string }
	if err := json.Unmarshal(out, &info); err != nil {
		return err
	}
	// The same files at two places, so that the server's cache of one is not
	// in the way of the other.
	name := strings.NewReplacer("/", "_", "@", "_").Replace(module)
	original := filepath.Join(work, name)
	if err := copyModule(info.Dir, original, copyFile); err != nil {
		return err
	}
	pkgs, err := load(original)
	if err != nil {
		return err
	}
	functions, sources, err := functionsOf(pkgs)
	if err != nil {
		return err
	}
	ctx := context.Background()
	c, err := client.NewStdioMCPClient(server, append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off", "TMPDIR="+work))
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Initialize(ctx, mcp.InitializeRequest{Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION}}); err != nil {
		return err
	}
	for i, k := range kinds {
		if !run(k) {
			continue
		}
		start := time.Now()
		plants, err := compiling(sources, choose(k, functions))
		if err != nil {
			return err
		}
		planted := filepath.Join(work, fmt.Sprintf("%s_%d", name, i))
		if err := copyModule(original, planted, os.Link); err != nil {
			return err
		}
		for file, src := range apply(sources, plants) {
			rel, err := filepath.Rel(original, file)
			if err != nil {
				return err
			}
			// not through the link, which is the original file too
			if err := os.Remove(filepath.Join(planted, rel)); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(planted, rel), src, 0o644); err != nil {
				return err
			}
		}
		if err := ask(ctx, c, k, module, original, planted, plants, &total[i]); err != nil {
			return fmt.Errorf("%s: %w", k.tool, err)
		}
		if err := os.RemoveAll(planted); err != nil {
			return err
		}
		note("TIME %.1fs %s %s", time.Since(start).Seconds(), k.tool, module)
	}
	return nil
}

// finding is one answer of a tool, with the file relative to the module.
type finding struct {
	file    string
	line    int
	message string
}

// ask compares what the tool says about both copies.
func ask(ctx context.Context, c *client.Client, k kind, module, original, planted string, plants []*plant, n *count) error {
	// Plants with arguments of their own are asked about one set at a time.
	groups := map[string][]*plant{}
	for _, p := range plants {
		key, err := json.Marshal(p.args)
		if err != nil {
			return err
		}
		groups[string(key)] = append(groups[string(key)], p)
	}
	if len(plants) == 0 && k.args == nil && k.tool != "find_resource_leak" && k.tool != "find_taint_flow" {
		groups["null"] = nil
	}
	for key, group := range groups {
		args := map[string]any{}
		for name, v := range k.args {
			args[name] = v
		}
		if err := json.Unmarshal([]byte(key), &args); err != nil {
			return err
		}
		if args == nil { // null clears the map
			args = map[string]any{}
			for name, v := range k.args {
				args[name] = v
			}
		}
		before, err := call(ctx, c, k.tool, args, original)
		if err != nil {
			return err
		}
		reported := func(p *plant) bool {
			return slices.ContainsFunc(before, func(f finding) bool {
				return filepath.Join(original, f.file) == p.file && p.first <= f.line && f.line <= p.last
			})
		}
		if k.fresh {
			group = slices.DeleteFunc(group, reported)
		}
		after, err := call(ctx, c, k.tool, args, planted)
		if err != nil {
			return err
		}
		n.before += len(before)
		n.planted += len(group)
		found := map[*plant]bool{}
		for _, f := range after {
			if slices.Contains(before, f) {
				continue
			}
			i := slices.IndexFunc(group, func(p *plant) bool {
				return filepath.Join(original, f.file) == p.file && p.first <= f.line && f.line <= p.last
			})
			if i >= 0 {
				found[group[i]] = true
				continue
			}
			n.elsewhere++
			note("ELSEWHERE %s %s %s:%d %s", k.tool, module, f.file, f.line, f.message)
		}
		n.found += len(found)
		for _, p := range group {
			if reported(p) {
				rel, _ := filepath.Rel(original, p.file)
				note("ALREADY %s (%s) %s %s:%d-%d %v", k.tool, k.name, module, rel, p.first, p.last, p.args)
				n.already++
			}
		}
		for _, f := range before {
			note("BEFORE %s %s %s:%d %s", k.tool, module, f.file, f.line, f.message)
		}
		for _, p := range group {
			if rel, _ := filepath.Rel(original, p.file); found[p] {
				note("FOUND %s (%s) %s %s:%d-%d %v", k.tool, k.name, module, rel, p.first, p.last, p.args)
			} else {
				note("MISSED %s (%s) %s %s:%d-%d %v", k.tool, k.name, module, rel, p.first, p.last, p.args)
			}
		}
	}
	return nil
}

func note(format string, args ...any) {
	if *verbose {
		fmt.Printf(format+"\n", args...)
	}
}

func call(ctx context.Context, c *client.Client, tool string, args map[string]any, dir string) ([]finding, error) {
	request := mcp.CallToolRequest{}
	request.Params.Name = tool
	all := map[string]any{"path": dir, "format": "grouped"} // the default merges findings
	for k, v := range args {
		all[k] = v
	}
	request.Params.Arguments = all
	result, err := c.CallTool(ctx, request)
	if err != nil {
		return nil, err
	}
	text, ok := result.Content[0].(mcp.TextContent)
	if !ok || result.IsError {
		return nil, fmt.Errorf("answer to %v: %v", args, result.Content)
	}
	var answer struct {
		Root  string
		Total *int
		Files map[string][]struct{ Loc, Msg string }
		// find_taint_flow and check_path_property have a format of their own.
		Hits []struct {
			Message        string
			Sink, Location struct {
				File string
				Line int
			}
		}
	}
	if err := json.Unmarshal([]byte(text.Text), &answer); err != nil {
		return nil, err
	}
	var findings []finding
	for file, hits := range answer.Files {
		if !filepath.IsAbs(file) {
			file = filepath.Join(answer.Root, file)
		}
		rel, err := filepath.Rel(dir, file)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil, fmt.Errorf("finding outside the module: %s", file)
		}
		for _, h := range hits {
			var line, column int
			if _, err := fmt.Sscanf(h.Loc, ":%d:%d", &line, &column); err != nil {
				return nil, fmt.Errorf("position %q: %w", h.Loc, err)
			}
			findings = append(findings, finding{rel, line, h.Msg})
		}
	}
	for _, h := range answer.Hits {
		at := h.Location
		if at.File == "" {
			at = h.Sink
		}
		rel, err := filepath.Rel(dir, at.File)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil, fmt.Errorf("finding outside the module: %q", at.File)
		}
		findings = append(findings, finding{rel, at.Line, h.Message})
	}
	if answer.Total == nil || *answer.Total != len(findings) {
		return nil, fmt.Errorf("%d findings read from %.200s", len(findings), text.Text)
	}
	slices.SortFunc(findings, func(a, b finding) int { return cmp.Or(cmp.Compare(a.file, b.file), a.line-b.line) })
	return findings, nil
}

// choose takes up to *limit functions that have a place for the bug, spread
// over the module.
func choose(k kind, functions []*function) []*plant {
	var plants []*plant
	planted := map[string]bool{}
	for _, f := range functions {
		if p := k.find(f); p != nil {
			p.pkg = f.pkg
			if name := f.pkg.PkgPath + "." + f.receiver(); k.perType && planted[name] {
				continue
			} else {
				planted[name] = true
			}
			plants = append(plants, p)
		}
	}
	if len(plants) <= *limit {
		return plants
	}
	chosen := make([]*plant, *limit)
	for i := range chosen {
		chosen[i] = plants[i*len(plants) / *limit]
	}
	return chosen
}

// compiling leaves out the plants in files that do not compile with them. A
// plant changes the body of a function, so only its own package can fail.
func compiling(sources map[string][]byte, plants []*plant) ([]*plant, error) {
	for {
		changed := apply(sources, plants)
		bad := map[string]bool{}
		checked := map[*packages.Package]bool{}
		for _, p := range plants {
			if checked[p.pkg] {
				continue
			}
			checked[p.pkg] = true
			if err := check(p.pkg, changed, func(file string) { bad[file] = true }); err != nil {
				return nil, err
			}
		}
		if len(bad) == 0 {
			return plants, nil
		}
		kept := slices.DeleteFunc(slices.Clone(plants), func(p *plant) bool { return bad[p.file] })
		if len(kept) == len(plants) {
			return nil, fmt.Errorf("files without a plant do not compile: %v", bad)
		}
		plants = kept
	}
}

// check type-checks pkg with the changed files, and calls fail with each file
// that has an error.
func check(pkg *packages.Package, changed map[string][]byte, fail func(file string)) error {
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range pkg.CompiledGoFiles {
		var src any
		if text, ok := changed[name]; ok {
			src = text
		}
		file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if file == nil {
			return err
		}
		if err != nil {
			fail(name)
		}
		files = append(files, file)
	}
	config := types.Config{
		Importer: importer(func(path string) (*types.Package, error) {
			if path == "unsafe" {
				return types.Unsafe, nil
			}
			if imp := pkg.Imports[path]; imp != nil {
				return imp.Types, nil
			}
			return nil, fmt.Errorf("no package %s", path)
		}),
		Sizes: pkg.TypesSizes,
		Error: func(err error) {
			var e types.Error
			if errors.As(err, &e) {
				fail(fset.Position(e.Pos).Filename)
			}
		},
	}
	_, _ = config.Check(pkg.PkgPath, fset, files, nil) // the errors went to fail
	return nil
}

type importer func(path string) (*types.Package, error)

func (i importer) Import(path string) (*types.Package, error) { return i(path) }

// apply returns the changed files.
func apply(sources map[string][]byte, plants []*plant) map[string][]byte {
	files := map[string][]byte{}
	sorted := slices.Clone(plants)
	slices.SortFunc(sorted, func(a, b *plant) int { return b.start - a.start })
	for _, p := range sorted {
		src, ok := files[p.file]
		if !ok {
			src = sources[p.file]
		}
		files[p.file] = slices.Concat(src[:p.start], []byte(p.text), src[p.end:])
	}
	return files
}

func load(dir string) ([]*packages.Package, error) {
	return packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedDeps |
			packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedTypesSizes,
		Dir: dir, Env: append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off"),
	}, "./...")
}

// functionsOf returns the functions written by hand, and the files they are in.
func functionsOf(pkgs []*packages.Package) ([]*function, map[string][]byte, error) {
	var functions []*function
	sources := map[string][]byte{}
	for _, pkg := range pkgs {
		if len(pkg.Errors) > 0 {
			return nil, nil, fmt.Errorf("does not compile: %v", pkg.Errors[0])
		}
		own := map[string][]byte{}
		for _, file := range pkg.Syntax {
			name := pkg.Fset.Position(file.Package).Filename
			if ast.IsGenerated(file) || !slices.Contains(pkg.GoFiles, name) {
				continue
			}
			src, err := os.ReadFile(name)
			if err != nil {
				return nil, nil, err
			}
			sources[name] = src
			own[name] = src
			for _, d := range file.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
					functions = append(functions, &function{pkg, fd, src, own})
				}
			}
		}
	}
	return functions, sources, nil
}

// copyModule puts the files that a build reads at another place.
func copyModule(from, to string, file func(from, to string) error) error {
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		switch {
		case d.IsDir() && d.Name() == "testdata":
			return filepath.SkipDir
		case d.IsDir():
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		case strings.HasSuffix(path, "_test.go"):
			return nil
		}
		return file(path, filepath.Join(to, rel))
	})
}

// copyFile makes a copy that can be written, unlike files of the module cache.
func copyFile(from, to string) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, data, 0o644)
}
