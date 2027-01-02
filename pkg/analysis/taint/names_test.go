// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package taint

import (
	"slices"
	"strings"
	"testing"
)

// TestSinkNames: which calls a sink's name means. The types are as in net/http
// (Get) and database/sql (Query).
func TestSinkNames(t *testing.T) {
	const code = `package testpkg

type Request struct{ Input string }

type Response struct{}

func Get(url string) (*Response, error) { return nil, nil }

type Client struct{}
type Header map[string][]string
type List[T any] struct{}
type DB struct{}
type Tx struct{}

func (*Client) Get(url string) (*Response, error) { return nil, nil }
func (Header) Get(key string) string              { return "" }
func (*List[T]) Get(i string) T                   { var t T; return t }
func (*DB) Query(query string)                    {}
func (*Tx) Query(query string, n int)             {}

func handler(r *Request, c *Client, h Header, l *List[int], db *DB, tx *Tx) {
	Get(r.Input)
	c.Get(r.Input)
	h.Get(r.Input)
	l.Get(r.Input)
	db.Query(r.Input)
	tx.Query(r.Input, 1)
}
`
	lines := strings.Split(code, "\n")
	engine, ipc := setupTaintProject(t, map[string]string{"main.go": code})
	for _, test := range []struct {
		pkg, name string
		want      []string
	}{
		{"testpkg", "Get", []string{"Get", "c.Get"}},
		{"testpkg.Client", "Get", []string{"c.Get"}},
		{"testpkg.Header", "Get", []string{"h.Get"}},
		{"testpkg.List", "Get", []string{"l.Get"}},
		{"testpkg", "Query", []string{"db.Query", "tx.Query"}},
		{"testpkg.Tx", "Query", []string{"tx.Query"}},
		{"testpkg.Client", "Query", nil},
		{"testpkg.Other", "Get", nil},
		{"testpkgClient", "Get", nil},
		{"other", "Get", nil},
	} {
		var got []string
		for _, flow := range NewTracker(engine, ipc, TaintConfig{
			Sources: []Source{{Package: "testpkg", Type: "Request"}},
			Sinks:   []Sink{{Package: test.pkg, Function: test.name, ArgIndex: -1}},
		}).Analyze() {
			call, _, _ := strings.Cut(strings.TrimSpace(lines[flow.Sink.Line-1]), "(")
			got = append(got, call)
		}
		slices.Sort(got)
		if !slices.Equal(got, test.want) {
			t.Errorf("%s.%s: flows to %v, want %v", test.pkg, test.name, got, test.want)
		}
	}
}
