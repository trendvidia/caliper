// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package templates

import (
	"strings"
	"testing"
)

// TestLockViolation_Field covers a mutex in a struct field (#57), and what
// the check says of a mutex whichever way it is reached. The comment on each
// function is what it should report: missing, deadlock, blocking or nothing.
func TestLockViolation_Field(t *testing.T) {
	src := `package testpkg

import (
	"bytes"
	"crypto/rand"
	"io"
	"sync"
)

type C struct {
	mu, mu2 sync.Mutex
	rw      sync.RWMutex
	cond    *sync.Cond
	n       int
	in      Inner
	buf     bytes.Buffer
	out     io.Writer
	up      *C
	wg      sync.WaitGroup
}

type Inner struct{ mu sync.Mutex }

func (i *Inner) release() { i.mu.Unlock() }
func (c *C) release() { c.mu.Unlock() }
func (c *C) releaseInner() { c.in.mu.Unlock() }
func releaseParam(m *sync.Mutex) { m.Unlock() }

// drain releases the lock it is called with, and balances what it takes after.
func (c *C) drain(more func() bool) {
	for more() {
		c.mu.Unlock()
		c.n++
		c.mu.Lock()
	}
	c.mu.Unlock()
}

// swap hands the lock back held.
func (c *C) swap() { c.mu.Unlock(); c.n++; c.mu.Lock() }

// lockIt takes the lock for its callers.
func (c *C) lockIt() { c.mu.Lock() }
func (c *C) usesLockIt() { c.lockIt(); defer c.mu.Unlock(); c.n++ }

func (c *C) Lock() { c.mu.Lock() }

type ctxLock struct{}

func (ctxLock) Lock() error { return nil }

type holder struct{ l ctxLock }

func okPair(c *C) { c.mu.Lock(); c.n++; c.mu.Unlock() }
func okDefer(c *C) { c.mu.Lock(); defer c.mu.Unlock(); c.n++ }
func okDeferBefore(c *C) { defer c.mu.Unlock(); c.mu.Lock() }
func okDeferClosure(c *C) { c.mu.Lock(); defer func() { c.n++; c.mu.Unlock() }() }
func okStar(c *C) { (*c).mu.Lock(); c.mu.Unlock() }
func okHelper(c *C) { c.mu.Lock(); c.release() }
func okHelperDrain(c *C) { c.mu.Lock(); c.drain(nil) }
func okHelperInner(c *C) { c.in.mu.Lock(); c.in.release() }
func okHelperOuter(c *C) { c.in.mu.Lock(); c.releaseInner() }
func okHelperParam(c *C) { c.mu.Lock(); releaseParam(&c.mu) }
func okMethodValue(c *C) func() { c.mu.Lock(); return c.mu.Unlock }
func okReturnedClosure(c *C) func() { c.mu.Lock(); return func() { c.mu.Unlock() } }
func okHeldByCaller(c *C) { c.mu.Unlock(); c.n++; c.mu.Lock() }
func okLockAll(cs []*C) { for _, c := range cs { c.mu.Lock(); defer c.mu.Unlock() } }
func okLoop(c *C) { for { c.mu.Lock(); c.n++; c.mu.Unlock() } }
func okReadTwice(c *C) { c.rw.RLock(); c.rw.RLock(); c.rw.RUnlock(); c.rw.RUnlock() }
func okTwoMutexes(c *C) { c.mu.Lock(); c.mu2.Lock(); c.mu2.Unlock(); c.mu.Unlock() }
func okReassigned(c, d *C) { c.mu.Lock(); c = d; c.mu.Lock(); c.mu.Unlock() }
func okFieldReassigned(c, d *C) { c.up.mu.Lock(); c.up = d; c.up.mu.Lock(); c.up.mu.Unlock() }
func okBalanced(c *C) { c.mu.Lock(); c.n++; c.mu.Unlock() }
func missingHelperBalanced(c *C) { c.mu.Lock(); okBalanced(c) }
func okLockWithError(h holder) { h.l.Lock() }
func okLiteral(c *C) { go func() { c.mu.Lock(); c.n++; c.mu.Unlock() }() }

func missingPlain(c *C) { c.mu.Lock(); c.n++ }
func missingBranch(c *C, b bool) { c.mu.Lock(); if b { return }; c.mu.Unlock() }
func missingInner(c *C) { c.in.mu.Lock(); c.mu.Unlock() }
func missingOther(c, d *C) { c.mu.Lock(); d.mu.Unlock() }
func missingHelperOther(c, d *C) { c.mu.Lock(); d.release() }
func missingSwap(c *C) { c.mu.Lock(); c.swap() }
func missingUnlockFirst(c *C, b bool) { c.mu.Lock(); c.mu.Unlock(); if b { c.mu.Lock() } }
func missingLiteral(c *C) { go func() { c.mu.Lock(); c.n++ }() }
func missingBesideLiteral(c *C) { c.mu.Lock(); go func() { c.mu.Lock(); c.n++; c.mu.Unlock() }() }
func missingCalledAlone(c *C) { c.mu.Lock() }
func okCallsIt(c *C) { c.mu.Lock(); c.n++; c.mu.Unlock(); missingCalledAlone(c) }
func missingHelperOtherField(c *C) { c.mu2.Lock(); releaseParam(&c.mu) }
func missingRead(c *C) { c.rw.RLock(); c.rw.Unlock() }

func deadlockPlain(c *C) { c.mu.Lock(); c.mu.Lock(); c.mu.Unlock() }
func deadlockDeferred(c *C) { c.mu.Lock(); defer c.mu.Unlock(); c.mu.Lock(); c.mu.Unlock() }
func deadlockUpgrade(c *C) { c.rw.RLock(); c.rw.Lock(); c.rw.Unlock(); c.rw.RUnlock() }
func deadlockBranch(c *C, b bool) { c.mu.Lock(); if b { c.mu.Lock() }; c.mu.Unlock() }
func deadlockLoop(c *C, b bool) { for { c.mu.Lock(); if b { continue }; c.mu.Unlock() } }

func blockingSend(c *C, ch chan int) { c.mu.Lock(); ch <- 1; c.mu.Unlock() }
func blockingReceive(c *C, ch chan int) { c.mu.Lock(); defer c.mu.Unlock(); c.n = <-ch }
func blockingWrite(c *C, w io.Writer) { c.mu.Lock(); defer c.mu.Unlock(); w.Write(nil) }
func blockingWaitGroup(c *C) { c.mu.Lock(); defer c.mu.Unlock(); c.wg.Wait() }
func blockingOtherStream(c, d *C) { c.mu.Lock(); defer c.mu.Unlock(); d.out.Write(nil) }
func okAfterUnlock(c *C, ch chan int) { c.mu.Lock(); c.n++; c.mu.Unlock(); if c.n > 0 { ch <- 1 } }
func okAfterHelper(c *C, ch chan int) { c.mu.Lock(); c.release(); ch <- 1 }
func okBuffer(c *C) { c.mu.Lock(); defer c.mu.Unlock(); c.buf.Write(nil) }
func okLocalBuffer(c *C) { var b bytes.Buffer; c.mu.Lock(); defer c.mu.Unlock(); b.Write(nil) }
func okOwnStream(c *C) { c.mu.Lock(); defer c.mu.Unlock(); c.out.Write(nil) }
func okCond(c *C) { c.mu.Lock(); defer c.mu.Unlock(); for c.n == 0 { c.cond.Wait() } }
func okRand(c *C, b []byte) { c.mu.Lock(); defer c.mu.Unlock(); rand.Read(b) }
func okSendInGoroutine(c *C, ch chan int) { c.mu.Lock(); defer c.mu.Unlock(); go func() { ch <- 1 }() }
`
	engine := setupProject(t, src)
	says := map[string]string{"missing": "without matching", "deadlock": "this deadlocks", "blocking": "blocking operation"}
	cases := 0
	for _, fc := range engine.FuncNodes() {
		name := fc.Func.Name.Name
		var kind string
		switch {
		case strings.HasPrefix(name, "missing"), strings.HasPrefix(name, "deadlock"), strings.HasPrefix(name, "blocking"):
			kind = name[:strings.IndexFunc(name, func(r rune) bool { return r < 'a' })]
		}
		cases++
		t.Run(name, func(t *testing.T) {
			got := (&LockViolation{CheckBlockingUnderLock: true}).Analyze(BuildContext(engine, fc))
			if kind == "" {
				if len(got) != 0 {
					t.Errorf("want nothing, got %q", got[0].Message)
				}
				return
			}
			if !strings.Contains(messages(got), says[kind]) {
				t.Errorf("want %q, got %q", says[kind], messages(got))
			}
		})
	}
	if want := strings.Count(src, "\nfunc "); cases != want {
		t.Errorf("%d functions ran, want %d", cases, want)
	}
}

func messages(fs []Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.Message + "\n")
	}
	return b.String()
}

// TestRace_FieldMutexProtects: the race checks accept a mutex in a struct
// field as protection, as they do a mutex that is a variable.
func TestRace_FieldMutexProtects(t *testing.T) {
	engine := setupProject(t, `package testpkg

import "sync"

type S struct{ mu sync.Mutex }

func grows(s *S) { xs := []int{}; for range 3 { go func() { s.mu.Lock(); xs = append(xs, 1); s.mu.Unlock() }() } }
`)
	if f := RunTemplate(engine, &SliceAppendRace{}); len(f) != 0 {
		t.Errorf("want nothing, got %q", f[0].Message)
	}
}
