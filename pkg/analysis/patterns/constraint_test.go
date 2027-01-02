// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package patterns

import (
	"go/token"
	"go/types"
	"strings"
	"testing"
)

// TestTypeMatches: a constraint matches the type it names and no other (#96).
func TestTypeMatches(t *testing.T) {
	pkg := types.NewPackage("example.com/x/client", "client")
	named := func(name string) *types.Named {
		return types.NewNamed(types.NewTypeName(token.NoPos, pkg, name, nil), types.NewStruct(nil, nil), nil)
	}
	client := named("Client")
	box := named("Box")
	box.SetTypeParams([]*types.TypeParam{types.NewTypeParam(types.NewTypeName(token.NoPos, pkg, "T", nil), types.Universe.Lookup("any").Type())})
	boxOfInt, err := types.Instantiate(nil, box, []types.Type{types.Typ[types.Int]}, true)
	if err != nil {
		t.Fatal(err)
	}
	ptr, slice := types.NewPointer(client), types.NewSlice(client)
	alias := types.NewAlias(types.NewTypeName(token.NoPos, pkg, "Other", nil), client)
	for _, test := range []struct {
		typ      types.Type
		match    string // separated by spaces
		mismatch string
	}{
		{client, "Client client.Client x/client.Client example.com/x/client.Client", "*Client lient other.Client int error ent.Client []Client"},
		{ptr, "*Client *client.Client *x/client.Client *example.com/x/client.Client Client client.Client example.com/x/client.Client", "**Client *Other []Client"},
		{slice, "[]Client []client.Client []example.com/x/client.Client", "Client client.Client *Client []*Client"},
		{types.NewMap(types.Typ[types.String], ptr), "map[string]*Client map[string]*client.Client", "Client client.Client *Client"},
		{types.NewPointer(slice), "*[]Client []Client", "Client"},
		{boxOfInt, "Box Box[int] client.Box client.Box[int] x/client.Box example.com/x/client.Box[int]", "Box[string] ox"},
		{types.NewPointer(boxOfInt), "*Box *client.Box[int] Box", "*Box[string]"},
		{alias, "Other client.Other Client client.Client", "*Client"},
		{types.Typ[types.Int], "int", "int64 error *int"},
		{types.Universe.Lookup("error").Type(), "error", "string"},
	} {
		for _, c := range strings.Fields(test.match) {
			if !typeMatches(test.typ, c) {
				t.Errorf("%s does not match %q", test.typ, c)
			}
		}
		for _, c := range strings.Fields(test.mismatch) {
			if typeMatches(test.typ, c) {
				t.Errorf("%s matches %q", test.typ, c)
			}
		}
	}
}

// TestConstraint_Unknown: a constraint that nothing could meet is an error, and
// not a pattern that never matches.
func TestConstraint_Unknown(t *testing.T) {
	p, err := Compile("$x.Do($_, $args...)")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"y", "$x", "args", "_"} {
		if _, err := p.ConstrainTypes(TypeConstraint{name: "int"}); err == nil || !strings.Contains(err.Error(), `["x"]`) {
			t.Errorf("type of %q: %v", name, err)
		}
		if _, err := p.ConstrainNames(NameConstraint{name: "a"}); err == nil {
			t.Errorf("name of %q: no error", name)
		}
		if err := NewPatternSet().Register("p", "$x.Do($_, $args...)", POptTypes(TypeConstraint{name: "int"}), POptNames(NameConstraint{"x": "a"})); err == nil {
			t.Errorf("pattern set, %q: no error", name)
		}
	}
	if _, err := p.ConstrainTypes(TypeConstraint{"x": "int"}); err != nil {
		t.Error(err)
	}
}
