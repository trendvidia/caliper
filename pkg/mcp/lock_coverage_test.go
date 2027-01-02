// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"context"
	"strings"
	"testing"
)

// TestMCP_FindLockViolation_Coverage holds the tool's description to what
// the check does, as TestMCP_FindRaceCondition_Coverage does for races.
func TestMCP_FindLockViolation_Coverage(t *testing.T) {
	const decls = `package testpkg

import (
	"io"
	"sync"
)

type C struct {
	mu  sync.Mutex
	n   int
	out io.Writer
}

var mu sync.Mutex
var rw sync.RWMutex
`
	for _, c := range []struct {
		name, says, src string
		found           bool
	}{
		{"missing unlock", "mu.Lock() without mu.Unlock() on some path", `
func f(b bool) { mu.Lock(); if b { return }; mu.Unlock() }`, true},
		{"wrong kind", "RLock() released by Unlock(), or Lock() by RUnlock()", `
func f() { rw.RLock(); rw.Unlock() }`, true},
		{"field", "A mutex is followed as a variable or as a field", `
func f(c *C) { c.mu.Lock(); c.n++ }`, true},
		{"double lock", "Locking a mutex the function already holds", `
func f() { mu.Lock(); mu.Lock(); mu.Unlock() }`, true},
		{"blocking", "A channel send or receive", `
func f(ch chan int) { mu.Lock(); ch <- 1; mu.Unlock() }`, true},
		{"blocking under a defer", "a lock that a defer releases included", `
func f(ch chan int) { mu.Lock(); defer mu.Unlock(); <-ch }`, true},

		{"index", "A mutex reached through an index or a call", `
func f(cs []*C) { cs[0].mu.Lock(); cs[0].n++ }`, false},
		{"deadlock in a helper", "A called function that takes a mutex its caller already holds", `
func g() { mu.Lock(); defer mu.Unlock() }
func f() { mu.Lock(); defer mu.Unlock(); g() }`, false},
		{"own stream", "A write to a stream in the same struct as the mutex", `
func f(c *C) { c.mu.Lock(); defer c.mu.Unlock(); c.out.Write(nil) }`, false},
		{"another kind of lock", "A Lock() whose result is used, or that takes arguments", `
type L struct{}
func (L) Lock() error { return nil }
func f(l L) { l.Lock() }`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, err := NewServer("test")
			if err != nil {
				t.Fatal(err)
			}
			dir := setupMCPProject(t, map[string]string{"code.go": decls + c.src})
			result, err := srv.handleFindLockViolation(context.Background(), makeRequest(map[string]any{"path": dir}))
			if err != nil {
				t.Fatal(err)
			}
			total := resultJSON(t, result)["total"].(float64)
			if got := total > 0; got != c.found {
				t.Errorf("%v findings, want some: %v", total, c.found)
			}
			if !strings.Contains(findLockViolationTool.Description, c.says) {
				t.Errorf("the description no longer says %q", c.says)
			}
		})
	}
}
