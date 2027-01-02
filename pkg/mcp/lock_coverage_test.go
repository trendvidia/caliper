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

import "sync"

type C struct {
	mu sync.Mutex
	n  int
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
		{"blocking on a branch", "on a branch between", `
func f(b bool, ch chan int) { mu.Lock(); if b { ch <- 1 }; mu.Unlock() }`, true},

		{"field", "Anything about a mutex reached through a field", `
func f(c *C) { c.mu.Lock(); c.n++ }`, false},
		{"double lock", "Locking a mutex twice", `
func f() { mu.Lock(); mu.Lock(); mu.Unlock() }`, false},
		{"blocking with no branch", "A blocking operation with no branch between it and the Lock()", `
func f(ch chan int) { mu.Lock(); ch <- 1; mu.Unlock() }`, false},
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
