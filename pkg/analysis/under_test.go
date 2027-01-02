// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package analysis

import (
	"slices"
	"testing"

	"golang.org/x/tools/go/packages"
)

func ids(pkgs []*packages.Package) []string {
	var ids []string
	for _, p := range pkgs {
		ids = append(ids, p.ID)
	}
	return ids
}

func TestSplitLoaded_Order(t *testing.T) {
	bad := []packages.Error{{Msg: "x"}}
	valid, failed := splitLoaded([]*packages.Package{
		{ID: "m/c", Errors: bad}, {ID: "m/b"}, {ID: "m/a", Errors: bad}, {ID: "m"},
	})
	// none has types, so none is valid
	if got, want := ids(append(valid, failed...)), []string{"m", "m/a", "m/b", "m/c"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
}

func TestEngine_Under(t *testing.T) {
	e := &Engine{
		pkgs: []*packages.Package{
			{ID: "m", Dir: "/m"}, {ID: "m/sub", Dir: "/m/sub"}, {ID: "m/sub/x", Dir: "/m/sub/x"},
			{ID: "m/subway", Dir: "/m/subway"}, {ID: "no dir"},
		},
		failed: []*packages.Package{{ID: "m/bad", Dir: "/m/bad"}, {ID: "m/sub/bad", Dir: "/m/sub/bad"}},
	}
	sub := e.Under("/m/sub")
	if got, want := ids(sub.Packages()), []string{"m/sub", "m/sub/x"}; !slices.Equal(got, want) {
		t.Errorf("packages %v, want %v", got, want)
	}
	if got, want := ids(sub.Failed()), []string{"m/sub/bad"}; !slices.Equal(got, want) {
		t.Errorf("failed %v, want %v", got, want)
	}
	if got := e.Under("/m/bad"); got != nil {
		t.Errorf("a directory with only a failed package: %v, want nil", ids(got.Packages()))
	}

	// a stdlib fork: the load names files in GOROOT, the caller in the fork
	e = &Engine{
		pkgs: []*packages.Package{{ID: "fmt", Dir: "/goroot/src/fmt"}, {ID: "os", Dir: "/goroot/src/os"}},
		opts: EngineOptions{pathRemap: &pathRemap{from: "/goroot/src", to: "/fork/src"}},
	}
	if got, want := ids(e.Under("/fork/src/os").Packages()), []string{"os"}; !slices.Equal(got, want) {
		t.Errorf("fork: packages %v, want %v", got, want)
	}
}
