// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import "testing"

// TestNilDeref_Paths: what counts as a check of the error or bool, what as a
// use that panics, and in which order (#105).
func TestNilDeref_Paths(t *testing.T) {
	src := `package testpkg

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
)

type T struct {
	Name string
	next *T
}

func (t *T) Get(err error) (*T, error) { return t, err }

type doer interface{ Do() }

func get() (*T, error)            { return nil, errors.New("x") }
func list() ([]int, error)        { return nil, nil }
func table() (map[int]int, error) { return nil, nil }
func header() (http.Header, error) { return nil, nil }
func callback() (func(), error)   { return nil, nil }
func iface() (any, bool)          { return nil, false }
func load(v **T)                  {}

func sameBlock() string {
	v, err := get() // want
	_ = err
	return v.Name
}

func sameStatement() (string, error) {
	v, err := get() // want
	return v.Name, err
}

func usedBefore(v *T) (err error) {
	_ = v.Name
	v, err = get()
	return err
}

func deferredEarly(url string) error {
	resp, err := http.Get(url) // want
	defer resp.Body.Close()
	return err
}

func deferNotReached(b bool) error {
	v, err := get()
	if b {
		return nil
	}
	if err != nil {
		return err
	}
	defer v.Get(nil)
	return nil
}

func checked() string {
	v, err := get()
	if err != nil {
		return ""
	}
	return v.Name
}

func shortCircuit() bool {
	v, err := get()
	return err == nil && v.Name != ""
}

func wrongOrder() bool {
	v, err := get() // want
	return v.Name != "" && err == nil
}

func receiverFirst() {
	v, err := get() // want
	v.Get(err)
}

func helper() string {
	v, err := get()
	fatal(err)
	return v.Name
}

func fatal(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func inCase() string {
	v, err := get()
	switch {
	case err != nil:
		return ""
	}
	return v.Name
}

// Missed: the graph holds the conditions of a switch in one block, so a check
// in a later case counts for the earlier ones too.
func otherCase(b bool) string {
	v, err := get()
	switch {
	case b:
		return v.Name
	case err != nil:
		return ""
	}
	return ""
}

func otherError() string {
	v, err := get() // want
	_, err = get()
	if err != nil {
		return ""
	}
	return v.Name
}

func wrapped() string {
	v, err := get()
	err = fmt.Errorf("x: %w", err)
	return v.Name
}

func otherValue() string {
	v, err := get()
	v = &T{}
	_ = err
	return v.Name
}

func setThroughPointer() string {
	v, err := get()
	load(&v)
	_ = err
	return v.Name
}

func nilChecked() string {
	v, err := get()
	if v == nil {
		return ""
	}
	_ = err
	return v.Name
}

func nilFirst() string {
	v, err := get()
	if nil != v {
		return v.Name
	}
	_ = err
	return ""
}

func otherCompared(o *T) string {
	v, err := get() // want
	if v != o {
		return v.Name
	}
	_ = err
	return ""
}

func shadowed() string {
	v, err := get()
	_ = err
	{
		v := &T{}
		_ = v.Name
	}
	return fmt.Sprint(v)
}

func loop(n int) {
	for range n {
		v, err := get()
		if err != nil {
			continue
		}
		_ = v.Name
	}
}

func loopUse(n int) {
	var last *T
	var err error
	for range n {
		if n > 1 {
			_ = last.Name
		}
		last, err = get() // want
	}
	_ = err
}

func later() func() string {
	v, err := get()
	_ = err
	return func() string { return v.Name }
}

func literalChecks() string {
	v, err := get()
	func() {
		if err != nil {
			panic(err)
		}
	}()
	return v.Name
}

func star() T {
	v, err := get() // want
	_ = err
	return *v
}

func index() int {
	v, err := list() // want
	_ = err
	return v[0]
}

func indexLen() int {
	v, err := list()
	_ = err
	if len(v) == 0 {
		return 0
	}
	return v[0]
}

func indexRange() {
	v, err := list()
	_ = err
	for i := range v {
		v[i]++
	}
}

func mapRead() int {
	v, err := table()
	_ = err
	return v[0]
}

func mapWrite() {
	v, err := table() // want
	_ = err
	v[0] = 1
}

func method() string {
	v, err := header()
	_ = err
	return v.Get("a")
}

func call() {
	v, err := callback() // want
	_ = err
	v()
}

func assertOK() {
	v, ok := iface()
	_ = ok
	if d, ok := v.(doer); ok {
		d.Do()
	}
	v.(doer).Do()
}

func assertVar() {
	v, ok := iface()
	_ = ok
	var d, isDoer = v.(doer)
	_, _ = d, isDoer
}

func assertPanics() {
	v, ok := iface() // want
	_ = ok
	v.(doer).Do()
}

func typeSwitch() {
	v, ok := iface()
	_ = ok
	switch v := v.(type) {
	case doer:
		v.Do()
	}
}

func typeSwitchSame() {
	v, ok := iface()
	_ = ok
	switch v.(type) {
	case doer:
		v.(doer).Do()
	}
}

func discarded() string {
	v, _ := get()
	return v.Name
}

func loadOrStore(m *sync.Map) (string, bool) {
	v, loaded := m.LoadOrStore(1, &T{})
	return v.(*T).Name, loaded
}

func loaded(m *sync.Map) (string, bool) {
	v, ok := m.Load(1) // want
	return v.(*T).Name, ok
}

func fromMap(m map[string]*T) (string, bool) {
	v, ok := m["a"] // want
	return v.Name, ok
}

func generic[P doer](m map[string]P) {
	v, ok := m["a"]
	_ = ok
	v.Do()
}

func value(m map[string]T) string {
	v, ok := m["a"]
	_ = ok
	return v.Name
}
`
	checkLines(t, src, RunTemplate(setupProject(t, src), &NilDeref{}))
}

// TestContextMisuse_Places: a comparison passes no context on, and a call is
// found wherever it is (#106).
func TestContextMisuse_Places(t *testing.T) {
	src := `package testpkg

import (
	"context"
	stdctx "context"
)

func f(ctx context.Context) any { return nil }

func compared(ctx context.Context) bool {
	return ctx != context.Background() && context.TODO() != ctx
}

func asserted(ctx context.Context) {
	s, _ := f(context.Background()).(string) // want
	_ = s
}

func inCase(ctx context.Context) {
	switch {
	case f(context.Background()) != nil: // want
	}
}

func renamed(ctx context.Context) {
	f(stdctx.Background()) // want
}

func twice(ctx context.Context) {
	f(context.Background()) // want
	f(context.Background()) // want
}

func cleanup(ctx context.Context) {
	defer f(context.Background())
	defer func() { f(context.Background()) }()
	defer f(context.TODO()) // want
}

type fake struct{}

func (fake) Background() context.Context { return nil }

func notThePackage(ctx context.Context) {
	context := fake{}
	f(context.Background())
}
`
	checkLines(t, src, RunTemplate(setupProject(t, src), &ContextMisuse{FlagTodo: true}))
}
