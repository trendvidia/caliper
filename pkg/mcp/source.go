// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// sourceFingerprint identifies the state of the source an analysis of the
// given paths reads, from the name, modification time and size of each file.
// Nothing is remembered between calls: an agent edits a file and asks again,
// and the answer has to be about the edited file (#64).
//
// A directory or a .go file stands for the whole module it is in, because
// the analysis type-checks what the package imports too. Code outside the
// module (a replaced or go.work module, a changed module cache) is not
// looked at. Any other file, a .gcl file say, stands for itself.
func sourceFingerprint(paths ...string) string {
	h := sha256.New()
	add := func(path string, info fs.FileInfo) {
		fmt.Fprintf(h, "%s\x00%d\x00%d\n", path, info.ModTime().UnixNano(), info.Size())
	}
	for _, path := range paths {
		// WalkDir does not follow a symlink, not even the one it starts at.
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			path = resolved
		}
		info, err := os.Stat(path)
		if err != nil {
			fmt.Fprintf(h, "%s\x00missing\n", path)
			continue
		}
		if !info.IsDir() {
			if !strings.HasSuffix(path, ".go") {
				add(path, info)
				continue
			}
			path = filepath.Dir(path)
		}
		walkSource(moduleRoot(path), path, add)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// walkSource calls add for each Go source and module file under root, in
// lexical order. It leaves out the directories that ./... leaves out, except
// on the way to target.
func walkSource(root, target string, add func(string, fs.FileInfo)) {
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // best-effort; ignore unreadable subtrees
		}
		if d.IsDir() {
			if skippedDir(d.Name()) && p != target && !isSubPath(p, target) {
				return filepath.SkipDir
			}
			return nil
		}
		switch name := d.Name(); {
		case strings.HasSuffix(name, ".go"), name == "go.mod", name == "go.sum", name == "go.work":
		default:
			return nil
		}
		info, err := d.Info()
		if err == nil && d.Type()&fs.ModeSymlink != 0 {
			info, err = os.Stat(p) // an edit changes the file linked to
		}
		if err == nil {
			add(p, info)
		}
		return nil
	})
}

// skippedDir reports whether ./... leaves out directories of this name, or,
// for node_modules, whether they are large and hold no Go code of the project.
func skippedDir(name string) bool {
	switch name {
	case "vendor", "testdata", "node_modules":
		return true
	}
	return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

// moduleRoot returns the nearest directory at or above dir that holds a
// go.mod, or dir if there is none.
func moduleRoot(dir string) string {
	for d := dir; ; {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
		parent := filepath.Dir(d)
		if parent == d {
			return dir
		}
		d = parent
	}
}

// buildID identifies this build of caliper, so that results saved by another
// one are not reused. The version alone does not: every build from a modified
// working tree has the same one.
func buildID(version string) string {
	exe, err := os.Executable()
	if err != nil {
		return version
	}
	info, err := os.Stat(exe)
	if err != nil {
		return version
	}
	return fmt.Sprintf("%s %d %d", version, info.ModTime().UnixNano(), info.Size())
}
