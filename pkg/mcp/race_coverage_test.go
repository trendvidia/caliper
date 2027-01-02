// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"context"
	"strings"
	"testing"
)

// TestMCP_FindRaceCondition_Coverage holds the tool's description to what the
// check does (#52): each shape it claims is found, and each it disclaims is
// not, with the note beside the empty answer. A shape that moves from one
// list to the other fails here until the description and the note say so.
func TestMCP_FindRaceCondition_Coverage(t *testing.T) {
	const decls = `package testpkg

import "sync"

var _ sync.Mutex

type T struct {
	mu sync.Mutex
	n  int
	m  map[string]int
}

func (t *T) inc() { t.n++ }

var global int
`
	// says is the line of the description that makes the claim
	for _, c := range []struct{ name, says, src string }{
		{"variable", "Variable, map or struct field used in a go func() closure", `
func f() int { n := 0; go func() { n = 1 }(); return n }`},
		{"map", "Variable, map or struct field used in a go func() closure", `
func f() int { m := map[int]int{}; go func() { m[1] = 1 }(); return m[1] }`},
		{"field in one method", "Variable, map or struct field used in a go func() closure", `
func (t *T) f() int { go func() { t.n = 1 }(); return t.n }`},
	} {
		t.Run("found/"+c.name, func(t *testing.T) {
			data := findRaces(t, decls+c.src)
			if data["total"].(float64) == 0 {
				t.Error("no finding, but the description claims this shape")
			}
			if data["note"] != nil {
				t.Errorf("an answer with findings carries the empty answer's note: %v", data["note"])
			}
			describes(t, c.says)
		})
	}
	for _, c := range []struct{ name, says, src string }{
		{"field across methods", "A struct field locked in one method and used without the lock in another", `
func (t *T) Add() { t.mu.Lock(); defer t.mu.Unlock(); t.n++ }
func (t *T) Get() int { return t.n }`},
		{"named method", "A goroutine started on a named function or method", `
func (t *T) f() int { go t.inc(); return t.n }`},
		{"goroutines in a loop", "Goroutines that race only with each other", `
func f() { n := 0; for range 3 { go func() { n++ }() } }`},
		{"package variable", "Package-level variables", `
func f() int { go func() { global = 1 }(); return global }`},
		{"map returned from under its lock", "A map, slice or pointer returned from under its lock", `
func (t *T) All() map[string]int { t.mu.Lock(); defer t.mu.Unlock(); return t.m }
func (t *T) Put(k string) { t.mu.Lock(); defer t.mu.Unlock(); t.m[k] = 1 }`},
	} {
		t.Run("not found/"+c.name, func(t *testing.T) {
			data := findRaces(t, decls+c.src)
			if total := data["total"].(float64); total != 0 {
				t.Errorf("%v findings, but the description says this shape is not caught", total)
			}
			if note, _ := data["note"].(string); !strings.HasPrefix(note, "Not proof of no races") {
				t.Errorf("the empty answer's note is %q", note)
			}
			describes(t, c.says)
		})
	}
}

func findRaces(t *testing.T, src string) map[string]any {
	t.Helper()
	srv, err := NewServer("test")
	if err != nil {
		t.Fatal(err)
	}
	dir := setupMCPProject(t, map[string]string{"code.go": src})
	result, err := srv.handleFindRaceCondition(context.Background(), makeRequest(map[string]any{"path": dir}))
	if err != nil {
		t.Fatal(err)
	}
	return resultJSON(t, result)
}

func describes(t *testing.T, says string) {
	t.Helper()
	if !strings.Contains(findRaceConditionTool.Description, says) {
		t.Errorf("the description no longer says %q", says)
	}
}

// TestMCP_FindUnlockedField: the shape find_race_condition disclaims above is
// what this tool is for.
func TestMCP_FindUnlockedField(t *testing.T) {
	srv, err := NewServer("test")
	if err != nil {
		t.Fatal(err)
	}
	dir := setupMCPProject(t, map[string]string{"code.go": `package testpkg

import "sync"

type T struct {
	mu sync.Mutex
	n  int
}

func (t *T) Add()     { t.mu.Lock(); defer t.mu.Unlock(); t.n++ }
func (t *T) Get() int { return t.n }
`})
	result, err := srv.handleFindUnlockedField(context.Background(), makeRequest(map[string]any{"path": dir}))
	if err != nil {
		t.Fatal(err)
	}
	if total := resultJSON(t, result)["total"].(float64); total != 1 {
		t.Errorf("%v findings, want 1", total)
	}
}
