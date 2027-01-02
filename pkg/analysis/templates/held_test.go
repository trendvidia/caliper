// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"slices"
	"strings"
	"testing"
)

// wantLines returns the lines of src that end with the mark.
func wantLines(src, mark string) []int {
	var lines []int
	for i, l := range strings.Split(src, "\n") {
		if strings.HasSuffix(l, mark) {
			lines = append(lines, i+1)
		}
	}
	return lines
}

func checkLines(t *testing.T, src string, findings []Finding) {
	t.Helper()
	var got []int
	for _, f := range findings {
		got = append(got, f.Location.Line)
	}
	slices.Sort(got)
	want, lines := wantLines(src, "// want"), strings.Split(src, "\n")
	for _, l := range got {
		if !slices.Contains(want, l) {
			t.Errorf("reported, and correct: line %d: %s", l, lines[l-1])
		}
	}
	for _, l := range want {
		if !slices.Contains(got, l) {
			t.Errorf("not reported: line %d: %s", l, lines[l-1])
		}
	}
	if len(got) != len(slices.Compact(slices.Clone(got))) {
		t.Errorf("reported twice: %v", got)
	}
}

// TestResourceLeak_Paths has the forms that #103 found in published code. The
// acquisitions marked with want leak.
func TestResourceLeak_Paths(t *testing.T) {
	src := `package testpkg

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
)

func deferred(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Stat()
	return err
}

func none(name string) error {
	f, err := os.Open(name) // want
	if err != nil {
		return err
	}
	_, err = f.Stat()
	return err
}

func equalNil(name string) {
	f, err := os.Open(name)
	if err == nil {
		f.Close()
	}
}

func isErr(name string) error {
	f, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		log.Fatal(err)
	}
	return f.Close()
}

func nilFile(name string) {
	f, _ := os.Open(name)
	if f == nil {
		return
	}
	f.Close()
}

func cases(name string) error {
	f, err := os.Open(name)
	switch {
	case err != nil:
		return err
	}
	return f.Close()
}

func casesLeak(name string, b bool) error {
	f, err := os.Open(name) // want
	switch {
	case err != nil, b:
		return err
	}
	return f.Close()
}

func casesLeakFirst(name string, b bool) error {
	f, err := os.Open(name) // want
	switch {
	case b, err != nil:
		return err
	}
	return f.Close()
}

func defaultFirst(name string) error {
	f, err := os.Open(name)
	switch {
	default:
		return f.Close()
	case err != nil:
		return err
	}
}

func defaultFirstLeak(name string) error {
	f, err := os.Open(name) // want
	switch {
	default:
		_ = f
		return nil
	case err != nil:
		return err
	}
}

func not(name string) error {
	f, err := os.Open(name)
	if !(err == nil) {
		return err
	}
	return f.Close()
}

func appended(name string, files []*os.File) []*os.File {
	f, _ := os.Open(name)
	files = append(files, f)
	return files
}

func converted(name string, closers map[string]io.Closer) {
	f, _ := os.Open(name)
	closers[name] = io.Closer(f)
}

func looksGeneric[T any](v T) { _ = v }

func passedToGenericLook(name string) {
	f, _ := os.Open(name) // want
	looksGeneric(f)
}

type box[T any] struct{}

func (box[T]) look(v T) { _ = v }

func passedToGenericMethod(name string) {
	f, _ := os.Open(name) // want
	box[*os.File]{}.look(f)
}

func either(name string, b bool) error {
	f, err := os.Open(name) // want
	if err != nil || b {
		return err
	}
	return f.Close()
}

func neither(name string, b bool) error {
	f, err := os.Open(name) // want
	if !(err == nil && b) {
		return err
	}
	return f.Close()
}

func both(name string, b bool) error {
	f, err := os.Open(name)
	if err != nil && b {
		return err
	}
	return f.Close()
}

func otherError(name string) error {
	f, err := os.Open(name) // want
	if err != nil {
		return err
	}
	_, err = f.Stat()
	if err != nil {
		return err
	}
	return f.Close()
}

func shadowed(name string) error {
	f, err := os.Open(name) // want
	if err != nil {
		return err
	}
	if _, err := f.Stat(); err != nil {
		return err
	}
	return f.Close()
}

func inCondition(name string) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	if _, err := f.Write(nil); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return nil
}

func closure(name string) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
}

func methodValue(name string, cleanup func(func() error)) {
	f, err := os.Open(name)
	if err != nil {
		return
	}
	cleanup(f.Close)
}

func deferInBranch(name string, b bool) {
	f, err := os.Open(name) // want
	if err != nil {
		return
	}
	if b {
		defer f.Close()
	}
}

func returned(name string) (io.ReadCloser, error) {
	f, err := os.Open(name)
	return f, err
}

func named(name string) (f *os.File, err error) {
	f, err = os.Open(name)
	return
}

type holder struct{ r *os.File }

func stored(name string) *holder {
	f, _ := os.Open(name)
	return &holder{r: f}
}

func assigned(name string, h *holder) {
	f, _ := os.Open(name)
	h.r = f
}

func blank(name string) {
	f, _ := os.Open(name) // want
	_ = f
}

func sent(name string, c chan *os.File) {
	f, _ := os.Open(name)
	c <- f
}

func read(name string) ([]byte, error) {
	f, err := os.Open(name) // want
	if err != nil {
		return nil, err
	}
	return io.ReadAll(bufio.NewReader(f))
}

func closes(f *os.File)        { defer f.Close() }
func closesLater(f *os.File)   { closes(f) }
func looks(f *os.File)         { _, _ = f.Stat() }
func keeps[T any](v T) *T      { return &v }
func unknown(c io.Closer) bool { return c != nil }

func passed(name string) {
	f, _ := os.Open(name)
	closesLater(f)
}

func passedToLook(name string) {
	f, _ := os.Open(name) // want
	looks(f)
}

func passedGeneric(name string) {
	f, _ := os.Open(name)
	keeps(f)
}

func passedToVariable(name string, use func(io.Closer), look func(io.Reader)) {
	f, _ := os.Open(name)
	use(f)
}

func lookedAtByVariable(name string, look func(io.Reader)) {
	f, _ := os.Open(name) // want
	look(f)
}

func recursive(f *os.File) { recursive(f) }

func passedToRecursive(name string) {
	f, _ := os.Open(name) // want
	recursive(f)
}

var global *os.File

func toGlobal(name string) {
	global, _ = os.Open(name)
}

func inLoop(names []string) {
	for _, name := range names {
		f, err := os.Open(name) // want
		if err != nil {
			continue
		}
		looks(f)
	}
}

func body(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func bodyLeak(url string) ([]byte, error) {
	resp, err := http.Get(url) // want
	if err != nil {
		return nil, err
	}
	return io.ReadAll(resp.Body)
}

func bodyReturned(url string) (io.ReadCloser, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

func noResource() string {
	n, _ := os.Hostname()
	return n
}
`
	engine := setupProject(t, src)
	var findings []Finding
	for _, pattern := range []string{"$f, $err := os.Open($x)", "$f, $err = os.Open($x)", "$f, $err := os.Create($x)", "$r, $err := http.Get($x)", "$n, $_ := os.Hostname()"} {
		tmpl, err := NewResourceLeak(pattern, "")
		if err != nil {
			t.Fatal(err)
		}
		findings = append(findings, RunTemplate(engine, tmpl)...)
	}
	checkLines(t, src, findings)
	if !slices.ContainsFunc(findings, func(f Finding) bool { return strings.Contains(f.Suggestion, "defer resp.Body.Close()") }) {
		t.Error("no suggestion to close the body")
	}
}

// TestSQLInjection_Calls has the calls that #104 found missed, and constants.
func TestSQLInjection_Calls(t *testing.T) {
	src := `package testpkg

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
)

type conn struct{}

func (conn) Exec(ctx context.Context, sql string, args ...any) error { return nil }

type named struct{}

func (named) String() string { return "" }

type level int

func (level) String() string { return "" }

const table = "t"

func calls(ctx context.Context, db *sql.DB, c conn, q string, n int) (sql.Result, error) {
	rows, _ := db.Query("a" + q) // want
	_ = rows
	_ = c.Exec(ctx, "a"+q) // want
	_, _ = db.ExecContext(ctx, "a"+q) // want
	_ = db.QueryRow("a" + q).Scan(&n) // want
	if err := db.QueryRowContext(ctx, ("a" + q)).Scan(&n); err != nil { // want
		return nil, err
	}
	go func() { _ = c.Exec(ctx, "a"+q) }() // want
	_ = c.Exec(ctx, fmt.Sprintf("a %s", q)) // want
	_ = c.Exec(ctx, fmt.Sprintf("a %s", named{})) // want
	_ = c.Exec(ctx, fmt.Sprintf("a %s", level(n))) // want
	built := "a" + q
	_ = c.Exec(ctx, built) // want

	_ = c.Exec(ctx, "a", "b"+q)
	_ = c.Exec(ctx, "select "+"a"+table)
	_ = c.Exec(ctx, table)
	_ = c.Exec(ctx, fmt.Sprintf("a %s", table))
	_ = c.Exec(ctx, fmt.Sprintf("limit %d", n))
	_ = c.Exec(ctx, "savepoint "+strconv.Itoa(n)+" "+fmt.Sprintf("%d", n))
	_ = c.Exec(ctx, "a "+strconv.Quote(q)) // want
	_ = c.Exec(ctx, "a "+fmt.Sprintf("%s", q)) // want
	constant := "a" + table
	_ = c.Exec(ctx, constant)
	return db.Exec("a" + q) // want
}
`
	checkLines(t, src, RunTemplate(setupProject(t, src), &SQLInjection{}))
}
