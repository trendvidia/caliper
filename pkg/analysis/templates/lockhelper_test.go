// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import "testing"

// TestLockViolation_UnlockInHelper: a Lock() is not missing its Unlock()
// when a function called after it releases the same mutex on every path
// (#55). Each function of the source is a case, by name.
func TestLockViolation_UnlockInHelper(t *testing.T) {
	src := `package testpkg

import "sync"

var mu, other sync.Mutex
var rw sync.RWMutex

func unlockAfter(f func()) { defer mu.Unlock(); f() }
func unlockSometimes(b bool) { if b { mu.Unlock() } }
func unlockBothWays(b bool) { if b { mu.Unlock(); return }; mu.Unlock() }
func unlockOther() { other.Unlock() }
func unlockTwoDeep(f func()) { unlockAfter(f) }
func relock(f func()) { mu.Unlock(); f(); mu.Lock() }
func forever() { for { } }
func recursive(n int) { if n > 0 { recursive(n-1) } }
func unlockParam(m *sync.Mutex) { m.Unlock() }
func unlockSecond(a, b *sync.Mutex) { b.Unlock() }
func unlockGeneric[T any](m *sync.Mutex, v T) { m.Unlock() }
func runlock() { rw.RUnlock() }

type Embeds struct{ sync.Mutex }

func (e *Embeds) finish() { e.Unlock() }

type Generic[T any] struct{ sync.Mutex }

func (g *Generic[T]) finish() { g.Unlock() }

type finisher interface{ finish() }

// released
func okHandsOver(f func()) { mu.Lock(); unlockAfter(f) }
func okInExpression(f func() int) int { mu.Lock(); return unlockAfterInt(f) }
func unlockAfterInt(f func() int) int { defer mu.Unlock(); return f() }
func okDeferred(f func()) { mu.Lock(); defer unlockAfter(f) }
func okGoroutine(f func()) { mu.Lock(); go unlockAfter(f) }
func okBothWays(b bool) { mu.Lock(); unlockBothWays(b) }
func okTwoDeep(f func()) { mu.Lock(); unlockTwoDeep(f) }
func okEachBranch(b bool, f func()) { mu.Lock(); if b { unlockAfter(f) } else { mu.Unlock() } }
func okParam() { var m sync.Mutex; m.Lock(); unlockParam(&m) }
func okSecondParam() { var m, n sync.Mutex; n.Lock(); unlockSecond(&m, &n) }
func okGeneric() { var m sync.Mutex; m.Lock(); unlockGeneric[int](&m, 1) }
func okGenericReceiver(g *Generic[int]) { g.Lock(); g.finish() }
func okReceiver(e *Embeds) { e.Lock(); e.finish() }
func okRead() { rw.RLock(); runlock() }

// not released
func badForgets(f func()) { mu.Lock(); f() }
func badOneBranch(b bool, f func()) { mu.Lock(); if b { unlockAfter(f) } }
func badSometimes(b bool) { mu.Lock(); unlockSometimes(b) }
func badOtherMutex() { mu.Lock(); unlockOther() }
func badRelock(f func()) { mu.Lock(); relock(f) }
func badForever() { mu.Lock(); forever() }
func badRecursive() { mu.Lock(); recursive(3) }
func badBefore(f func()) { unlockAfter(f); mu.Lock() }
func badOtherParam() { var m, n sync.Mutex; m.Lock(); unlockSecond(&m, &n) }
func badOtherReceiver(e, g *Embeds) { e.Lock(); g.finish() }
func badInterface(e *Embeds, f finisher) { e.Lock(); f.finish() }
func badWrongKind() { rw.Lock(); runlock() }
func badShadowed() { var mu sync.Mutex; mu.Lock(); unlockAfter(nil) }
`
	engine := setupProject(t, src)
	cases := 0
	for _, fc := range engine.FuncNodes() {
		name := fc.Func.Name.Name
		want := 0
		switch {
		case len(name) > 3 && name[:3] == "bad":
			want = 1
		case len(name) > 2 && name[:2] == "ok":
		default:
			continue
		}
		cases++
		t.Run(name, func(t *testing.T) {
			got := findingsOfKind((&LockViolation{}).Analyze(BuildContext(engine, fc)), "lock_violation")
			if len(got) != want {
				t.Errorf("%d findings, want %d: %v", len(got), want, got)
			}
		})
	}
	if cases != 26 {
		t.Errorf("%d cases ran, want 26", cases)
	}
}
