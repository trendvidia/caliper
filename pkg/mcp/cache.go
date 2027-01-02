// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"container/list"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/trendvidia/caliper/pkg/analysis"
)

const defaultMaxCacheEntries = 3

// engineCache is an LRU cache of analysis engines keyed by absolute path.
// It supports sub-path lookups: if /foo is cached and /foo/bar is requested,
// the /foo engine is reused since it loads ./... which covers sub-packages.
type engineCache struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List // front = most recently used
	maxSize int

	// pathLocks serializes both first-load AND subsequent analysis on the
	// same path. Distinct from per-cacheEntry locks because the lock must
	// exist BEFORE any engine is cached — otherwise a fan-out of N
	// parallel tool calls on a cold path triggers N concurrent
	// packages.Load invocations, which hammer the OS (file descriptors,
	// subprocess spawns, memory) and can panic in goroutines that aren't
	// covered by the stdio handler's recovery, killing the process.
	pathLocks map[string]*sync.Mutex

	// Stats
	hits   int64
	misses int64
}

type cacheEntry struct {
	path   string
	engine *analysis.Engine
	source string // sourceFingerprint of path, taken before the load
}

func newEngineCache(maxSize int) *engineCache {
	if maxSize <= 0 {
		maxSize = defaultMaxCacheEntries
	}
	return &engineCache{
		entries:   make(map[string]*list.Element),
		order:     list.New(),
		maxSize:   maxSize,
		pathLocks: make(map[string]*sync.Mutex),
	}
}

// get returns the engine cached for key and the source fingerprint it was
// loaded at, or nil. key comes from lock, and its lock must be held.
func (c *engineCache) get(key string) (*analysis.Engine, string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.entries[key]; ok {
		c.order.MoveToFront(elem)
		c.hits++
		entry := elem.Value.(*cacheEntry)
		return entry.engine, entry.source
	}
	c.misses++
	return nil, ""
}

// lock acquires the mutex that serializes both first-load and subsequent
// analysis for the given path. It returns the key the mutex belongs to, and
// an unlock function.
//
// The key is absPath, or the nearest cached parent directory that covers it,
// so that sub-path requests serialize against the engine they share. An
// engine may only be used while the lock of the key it is cached under is
// held.
//
// On a cold path (no cached engine yet) this still returns a real
// mutex — that's the critical fix for the parallel-fan-out crash.
func (c *engineCache) lock(absPath string) (key string, unlock func()) {
	c.mu.Lock()
	key = absPath
	if _, ok := c.entries[absPath]; !ok {
		parent := ""
		for path := range c.entries {
			if isSubPath(path, absPath) && len(path) > len(parent) {
				parent = path
			}
		}
		if parent != "" {
			key = parent
		}
	}
	pl, ok := c.pathLocks[key]
	if !ok {
		pl = &sync.Mutex{}
		c.pathLocks[key] = pl
	}
	c.mu.Unlock()

	pl.Lock()
	return key, pl.Unlock
}

// put adds an engine loaded at the given source fingerprint to the cache,
// evicting the least recently used entry if the cache is full.
func (c *engineCache) put(absPath string, engine *analysis.Engine, source string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Update existing entry.
	if elem, ok := c.entries[absPath]; ok {
		entry := elem.Value.(*cacheEntry)
		entry.engine = engine
		entry.source = source
		c.order.MoveToFront(elem)
		return
	}

	// Evict LRU if at capacity.
	if c.order.Len() >= c.maxSize {
		oldest := c.order.Back()
		if oldest != nil {
			c.order.Remove(oldest)
			delete(c.entries, oldest.Value.(*cacheEntry).path)
			// Nudge GC to reclaim the evicted engine's AST/type data.
			runtime.GC()
		}
	}

	entry := &cacheEntry{path: absPath, engine: engine, source: source}
	elem := c.order.PushFront(entry)
	c.entries[absPath] = elem
}

// invalidate removes the engine for the given path from the cache.
func (c *engineCache) invalidate(absPath string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.entries[absPath]; ok {
		c.order.Remove(elem)
		delete(c.entries, absPath)
	}
}

// stats returns cache hit and miss counts.
func (c *engineCache) stats() (hits, misses int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}

// size returns the number of cached entries.
func (c *engineCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// isSubPath reports whether child is under the parent directory.
func isSubPath(parent, child string) bool {
	parent = filepath.Clean(parent)
	child = filepath.Clean(child)
	if parent == child {
		return false // exact match handled separately
	}
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return !strings.HasPrefix(rel, "..")
}
