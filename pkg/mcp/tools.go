// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TrendVidia, LLC.

package mcp

// This file defines every MCP tool that Caliper exposes.
//
// Design principle: the LLM never writes formal logic (CTL, path quantifiers).
// Instead, each tool encapsulates the formal reasoning and exposes an
// intent-based interface with natural parameters. The tool descriptions are
// deliberately verbose — they ARE the training data for the LLM.

import (
	mcpsdk "github.com/mark3labs/mcp-go/mcp"
)

// --------------------------------------------------------------------------
// 1. Pattern Matching — the 80%
// --------------------------------------------------------------------------

var findPatternTool = mcpsdk.Tool{
	Name: "find_pattern",
	Description: `Find Go code matching a structural AST pattern. This is NOT a text search —
it understands Go syntax and matches based on code structure.

PATTERN SYNTAX:
  $x       — metavariable: matches any expression/identifier and captures it as "x"
  $_       — wildcard: matches any expression but does not capture
  $x...    — variadic: matches zero or more arguments/elements
  ...      — statement wildcard: matches zero or more statements in a block

EXAMPLES:
  "$x.Close()"                          → any Close() call on any receiver
  "if $err != nil { ... }"              → any error check block
  "fmt.Errorf($msg, $args...)"          → any fmt.Errorf call with any arguments
  "func($params...) ($results...) { ... }" → any function literal
  "$x, $err := $fn($args...)"           → any two-return-value assignment

TYPE CONSTRAINTS (optional):
  You can restrict metavariables to specific types. For example,
  setting type_constraints to {"x": "*os.File"} with pattern "$x.Close()"
  will only match Close() calls on *os.File values, not on other types.

ENCLOSING-CONTEXT FILTERS (optional):
  inside / not_inside restrict matches by their lexical surroundings.
  Each entry is one of:
    "go"                     — inside a go statement
    "defer"                  — inside a defer statement
    "callback_of:<pattern>"  — inside a func literal passed to a matching
                               call (e.g. "callback_of:time.AfterFunc")
    "call:<pattern>"         — inside the arguments of a matching call
                               (e.g. "call:ui.Do")
  A match passes when it is inside AT LEAST ONE of the "inside" entries
  (OR semantics) and inside NONE of the "not_inside" entries. Context is
  lexical: code in a named function called from a go statement elsewhere
  does not count as "inside go".
  Example — find widget mutations on background goroutines that are not
  wrapped in the UI-thread helper:
    pattern:    "$w.SetText($args...)"
    inside:     ["go", "callback_of:time.AfterFunc"]
    not_inside: ["call:ui.Do"]

USE THIS TOOL WHEN: you want to find specific code patterns, API usages,
or structural idioms across a codebase. For control-flow properties
(resource leaks, missing error checks), use the specialized tools instead.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"pattern": map[string]any{
				"type":        "string",
				"description": "Go code pattern with metavariables. See tool description for syntax.",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to search. Defaults to current working directory.",
			},
			"type_constraints": map[string]any{
				"type":                 "object",
				"description":          "Map of metavariable name → Go type. Only matches where the metavariable has that type. A package goes by its name or import path, or is left out. T also matches *T, and error each type that implements it. Example: {\"x\": \"*os.File\", \"err\": \"error\"}",
				"additionalProperties": map[string]any{"type": "string"},
			},
			"name_constraints": map[string]any{
				"type":                 "object",
				"description":          "Map of metavariable name → regex. Only matches where the bound identifier name matches the regex. Example: {\"fn\": \"^Test.*\", \"x\": \"^(db|conn)$\"}",
				"additionalProperties": map[string]any{"type": "string"},
			},
			"inside": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Enclosing-context specs; a match must be inside at least one. Entries: \"go\", \"defer\", \"callback_of:<pattern>\", \"call:<pattern>\". See tool description.",
			},
			"not_inside": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Enclosing-context specs; a match inside any of these is excluded. Same entry syntax as \"inside\".",
			},
			"negative": map[string]any{
				"type":        "boolean",
				"description": "If true, find functions where the pattern does NOT appear. Returns functions lacking the pattern. Default: false.",
			},
			"include_equivalences": map[string]any{
				"type":        "boolean",
				"description": "If true, also match semantically equivalent forms (e.g., 'x != nil' also matches '!(x == nil)'). Default: true.",
			},
		},
		Required: []string{"pattern"},
	},
}

var findTypeUsageTool = mcpsdk.Tool{
	Name: "find_type_usage",
	Description: `Find all usages of a specific Go type across the codebase. Returns where the
type is instantiated, passed as an argument, returned, stored in a field, or
used in a type assertion/switch.

USE THIS TOOL WHEN: you want to understand how a type is used before
refactoring it, or to find all places affected by a type change.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"type_name": map[string]any{
				"type":        "string",
				"description": "Fully qualified type name. Examples: '*os.File', 'context.Context', 'io.Reader', 'mypackage.Config'",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to search. Defaults to current working directory.",
			},
			"usage_kinds": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "string",
					"enum": []string{"instantiation", "argument", "return", "field", "type_assertion", "assignment", "all"},
				},
				"description": "Filter by usage kind. Default: [\"all\"]",
			},
		},
		Required: []string{"type_name"},
	},
}

// --------------------------------------------------------------------------
// 2. Control Flow Analysis — the 20% (CTL hidden inside)
// --------------------------------------------------------------------------

var findResourceLeakTool = mcpsdk.Tool{
	Name: "find_resource_leak",
	Description: `Find resources that are acquired but not properly released on all code paths.

It follows each path from the acquisition to a return or the end of the
function, and reports the resource if a path does not release it.

WHAT IT CATCHES:
  - f, err := os.Open() without f.Close(), on any path that has the file
  - rows, err := db.Query() without rows.Close()
  - resp, err := http.Get() without resp.Body.Close()

WHAT IS SAFE:
  - The path where the acquisition failed: if err != nil { return err }
  - A resource that is returned, stored, sent on a channel, or passed to a
    function that releases or keeps it

WHAT IT DOES NOT CATCH:
  - A resource that was handed over like this and is then never released
  - An acquisition inside a function literal

USE THIS TOOL WHEN: you suspect resource leaks, or before/after refactoring
code that handles resources. Also useful for reviewing new code that opens
files, connections, or locks.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"acquire_pattern": map[string]any{
				"type": "string",
				"description": `Pattern for the acquisition call. Uses the same syntax as find_pattern.
Examples:
  "os.Open($path)"          — matches os.Open
  "os.OpenFile($args...)"   — matches os.OpenFile
  "$db.Query($args...)"     — matches Query on any *sql.DB
  "$mu.Lock()"              — matches Lock on any sync.Mutex/RWMutex
`,
			},
			"release_method": map[string]any{
				"type":        "string",
				"description": "Method name that releases the resource. Default: \"Close\". For mutexes use \"Unlock\".",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
		},
		Required: []string{"acquire_pattern"},
	},
}

var findUncheckedErrorTool = mcpsdk.Tool{
	Name: "find_unchecked_error",
	Description: `Find function calls that return an error which is never checked.

This tool performs control-flow-aware analysis: it doesn't just look for
"_ = foo()" — it also finds cases where an error is assigned to a variable
that is never checked before being overwritten or going out of scope.

WHAT IT CATCHES:
  - Explicitly ignored errors:     "_ = f.Close()"
  - Silently discarded errors:     "f.Close()" (return value dropped)
  - Checked-then-shadowed errors:  err assigned but overwritten before use
  - Errors in defer statements:    "defer f.Close()" (common, configurable)

USE THIS TOOL WHEN: auditing error handling, reviewing new code, or
enforcing a "no ignored errors" policy.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides and infallible block apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
			"func_pattern": map[string]any{
				"type":        "string",
				"description": "Optional: only check calls matching this pattern. Example: \"$x.Close()\" to only check Close calls.",
			},
			"include_defers": map[string]any{
				"type":        "boolean",
				"description": "Whether to flag unchecked errors in defer statements. Default: false (deferred Close errors are commonly ignored intentionally).",
			},
			"include_explicit_blank": map[string]any{
				"type":        "boolean",
				"description": "Whether to flag explicit '_ = fn()' assignments. Default: true.",
			},
		},
	},
}

var findLockViolationTool = mcpsdk.Tool{
	Name: "find_lock_violation",
	Description: `Find lock/unlock discipline violations in concurrent code.

Checks that a Lock() has a matching Unlock() on every path after it, and
finds a mutex locked twice and a lock held across an operation that may block. A function that the
locker calls, or passes mu.Unlock to, may do the unlocking: the call is
followed to functions declared in the same package.

A mutex is followed as a variable or as a field: mu, c.mu or c.state.mu.

WHAT IT CATCHES:
  - mu.Lock() without mu.Unlock() on some path, such as an error return
  - RLock() released by Unlock(), or Lock() by RUnlock()
  - Locking a mutex the function already holds, which deadlocks
  - A channel send or receive, or a call such as Read, Write or Wait, while
    the lock is held, a lock that a defer releases included

WHAT IT DOES NOT CATCH:
  - A mutex reached through an index or a call: s.shards[i].mu.Lock()
  - A called function that takes a mutex its caller already holds
  - A write to a stream in the same struct as the mutex, w.out.Write under
    w.mu, which is usually what the mutex is for
  - A Lock() whose result is used, or that takes arguments

So zero findings does not mean the locking is right.

USE THIS TOOL WHEN: reviewing concurrent code, investigating deadlocks,
or auditing mutex usage.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
			"check_blocking_under_lock": map[string]any{
				"type":        "boolean",
				"description": "If true, also flag when a lock is held across potentially blocking operations (channel send/recv, I/O calls). Default: true.",
			},
		},
	},
}

var findNilDerefTool = mcpsdk.Tool{
	Name: "find_nil_deref",
	Description: `Find potential nil pointer dereferences by tracing pointer values through
the control flow graph.

Checks that pointers returned from functions that may return nil (indicated
by an accompanying error or ok boolean) are checked before being dereferenced.

WHAT IT CATCHES:
  - Using a pointer from a (value, error) return without checking error first,
    also in the next line: resp, err := http.Get(u); defer resp.Body.Close()
  - Using a value from a (value, ok) map/typeassert without checking ok
  - Checking an error only after a later call has overwritten it

WHAT COUNTS AS CHECKED:
  - Any use of the error or bool: a condition, or a function that gets it, such
    as fatal(err) or require.NoError(t, err)
  - A comparison of the value with nil, v.(T) with a second result, or a type
    switch on it

WHAT IT DOES NOT CATCH:
  - v, _ := f(): the check is left out on purpose. Use find_error_swallow.
  - A use inside a function literal, or a call with three or more results

USE THIS TOOL WHEN: reviewing code that handles pointers, map lookups,
or type assertions.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
			"func_pattern": map[string]any{
				"type":        "string",
				"description": "Optional: only analyze specific functions matching this pattern.",
			},
		},
	},
}

var checkPathPropertyTool = mcpsdk.Tool{
	Name: "check_path_property",
	Description: `Generic control-flow path property checker. This is the most powerful
analysis tool — it checks whether a given property holds on code paths
between two points.

This is the tool to use when the specialized tools (find_resource_leak,
find_lock_violation, etc.) don't cover your specific use case.

PROPERTY TYPES:
  "always_before"  — B must always occur before A on every path
  "always_after"   — A must always be followed by B on every path
  "never_between"  — C must never occur between A and B
  "exists_between" — C must occur at least once between A and B on some path
  "dominates"      — A must dominate B (A occurs on every path to B)

EXAMPLES:
  Check that validateInput() is always called before processRequest():
    from_pattern: "processRequest($args...)"
    property: "always_before"
    target_pattern: "validateInput($args...)"

  Check that a transaction is never committed without first checking errors:
    from_pattern: "$tx.Commit()"
    property: "always_before"
    target_pattern: "if $err != nil"

USE THIS TOOL WHEN: you need to verify an ordering or reachability property
between two code points that isn't covered by the specialized tools.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"from_pattern": map[string]any{
				"type":        "string",
				"description": "Pattern for the starting point (same syntax as find_pattern).",
			},
			"target_pattern": map[string]any{
				"type":        "string",
				"description": "Pattern for the property target.",
			},
			"property": map[string]any{
				"type": "string",
				"enum": []string{"always_before", "always_after", "never_between", "exists_between", "dominates"},
				"description": `The property to check:
  "always_before"  — target must always precede from_pattern
  "always_after"   — target must always follow from_pattern
  "never_between"  — exclude_pattern must never appear between from and target
  "exists_between" — exclude_pattern must appear at least once between from and target
  "dominates"      — from_pattern must dominate target_pattern
`,
			},
			"exclude_pattern": map[string]any{
				"type":        "string",
				"description": "For never_between/exists_between: the pattern that must not/must appear between from and target.",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
			"quantifier": map[string]any{
				"type":        "string",
				"enum":        []string{"all_paths", "any_path"},
				"description": "\"all_paths\" (default): property must hold on every path. \"any_path\": property must hold on at least one path.",
			},
		},
		Required: []string{"from_pattern", "target_pattern", "property"},
	},
}

// --------------------------------------------------------------------------
// 3. Transformations
// --------------------------------------------------------------------------

var applyTransformTool = mcpsdk.Tool{
	Name: "apply_transform",
	Description: `Apply a structural code transformation. Matches a pattern and replaces it
with a new pattern, preserving metavariable bindings.

This operates at the AST level — it understands Go syntax, preserves
comments and formatting, and applies gofmt to the result.

SYNTAX:
  The match and replace patterns use the same syntax as find_pattern.
  Metavariables captured in the match are available in the replacement.

EXAMPLES:
  Rename a function:
    match:   "oldPkg.OldFunc($args...)"
    replace: "newPkg.NewFunc($args...)"

  Add context parameter:
    match:   "$recv.DoSomething($args...)"
    replace: "$recv.DoSomething(ctx, $args...)"
    (with type_constraints: {"recv": "*mypackage.Client"})

  Replace error wrapping style:
    match:   "fmt.Errorf(\"failed to %s: %v\", $desc, $err)"
    replace: "fmt.Errorf(\"failed to %s: %w\", $desc, $err)"

USE THIS TOOL WHEN: you need to make a consistent change to a code pattern
across the codebase. Always use preview mode first to verify the changes.

Nothing is written if the changed code does not compile. Imports stay as they
are: if the replacement needs another one, use migrate_api.`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"match": map[string]any{
				"type":        "string",
				"description": "Pattern to match (same syntax as find_pattern).",
			},
			"replace": map[string]any{
				"type":        "string",
				"description": "Replacement pattern. Use the same metavariable names as in match.",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to transform. Defaults to current working directory.",
			},
			"type_constraints": map[string]any{
				"type":                 "object",
				"description":          "Type constraints on metavariables (same as find_pattern).",
				"additionalProperties": map[string]any{"type": "string"},
			},
			"allow_errors": map[string]any{
				"type":        "boolean",
				"description": "Write even if the changed code does not compile. Default: false, which writes nothing then. For changes made in steps, such as renaming the uses of a function before its declaration.",
			},
			"preview": map[string]any{
				"type":        "boolean",
				"description": "If true (default), show what would change without applying. Set to false to apply changes.",
			},
		},
		Required: []string{"match", "replace"},
	},
}

var migrateAPITool = mcpsdk.Tool{
	Name: "migrate_api",
	Description: `Migrate from one API to another across the entire codebase. This is a
higher-level tool than apply_transform — it handles:

  - Function/method renames
  - Parameter reordering, addition, removal
  - Return value changes
  - Import path updates
  - Chained transformations (multiple rules applied in sequence)

EXAMPLES:
  Migrate from io/ioutil to io+os (Go 1.16+):
    rules: [
      {"old": "ioutil.ReadAll($r)", "new": "io.ReadAll($r)"},
      {"old": "ioutil.ReadFile($f)", "new": "os.ReadFile($f)"},
      {"old": "ioutil.WriteFile($f, $d, $p)", "new": "os.WriteFile($f, $d, $p)"}
    ]
    update_imports: true

USE THIS TOOL WHEN: doing API migrations, library upgrades, or large-scale
refactoring that involves changing how functions are called.`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"rules": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"old": map[string]any{
							"type":        "string",
							"description": "Pattern for the old API call.",
						},
						"new": map[string]any{
							"type":        "string",
							"description": "Replacement pattern for the new API call.",
						},
						"type_constraints": map[string]any{
							"type":                 "object",
							"description":          "Type constraints on metavariables of old (same as find_pattern). Code that an earlier rule wrote has no types and does not match.",
							"additionalProperties": map[string]any{"type": "string"},
						},
					},
					"required": []string{"old", "new"},
				},
				"description": "List of transformation rules to apply in sequence.",
			},
			"update_imports": map[string]any{
				"type":        "boolean",
				"description": "Automatically add new imports and remove unused old imports. Default: true.",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to transform. Defaults to current working directory.",
			},
			"allow_errors": map[string]any{
				"type":        "boolean",
				"description": "Write even if the changed code does not compile. Default: false, which writes nothing then. For changes made in steps, such as renaming the uses of a function before its declaration.",
			},
			"preview": map[string]any{
				"type":        "boolean",
				"description": "If true (default), show what would change without applying.",
			},
		},
		Required: []string{"rules"},
	},
}

var addMissingCleanupTool = mcpsdk.Tool{
	Name: "add_missing_cleanup",
	Description: `Automatically insert missing cleanup/defer statements for resources.

This combines find_resource_leak with a transformation: for each detected
leak, it inserts a 'defer resource.Release()' immediately after the
acquisition, with proper error checking.

WHAT IT GENERATES:
  For "f, err := os.Open(path)" without defer:
    → inserts "defer f.Close()" after the error check

  For "$mu.Lock()" without Unlock on error path:
    → inserts "defer $mu.Unlock()" or wraps the error path

USE THIS TOOL WHEN: you've found resource leaks with find_resource_leak
and want to auto-fix them. Always preview first.`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"acquire_pattern": map[string]any{
				"type":        "string",
				"description": "Pattern for the acquisition (same as find_resource_leak).",
			},
			"release_method": map[string]any{
				"type":        "string",
				"description": "Method to call for cleanup. Default: \"Close\".",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file. Defaults to current working directory.",
			},
			"allow_errors": map[string]any{
				"type":        "boolean",
				"description": "Write even if the changed code does not compile. Default: false, which writes nothing then. For changes made in steps, such as renaming the uses of a function before its declaration.",
			},
			"preview": map[string]any{
				"type":        "boolean",
				"description": "If true (default), show what would change without applying.",
			},
		},
		Required: []string{"acquire_pattern"},
	},
}

// --------------------------------------------------------------------------
// 4. Inspection & Validation
// --------------------------------------------------------------------------

var explainMatchTool = mcpsdk.Tool{
	Name: "explain_match",
	Description: `Explain WHY a pattern matches (or doesn't match) at a specific location.

Returns a step-by-step breakdown of how each part of the pattern was
matched against the code, including metavariable bindings, type resolution,
and which equivalences (isomorphisms) were applied.

USE THIS TOOL WHEN: a find_pattern or analysis result is surprising and
you want to understand the matching logic, or when debugging why an
expected match wasn't found.`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"pattern": map[string]any{
				"type":        "string",
				"description": "The pattern to explain matching for.",
			},
			"file": map[string]any{
				"type":        "string",
				"description": "The file containing the code to match against.",
			},
			"line": map[string]any{
				"type":        "integer",
				"description": "The line number to examine. It is an error if no code starts on it.",
			},
		},
		Required: []string{"pattern", "file", "line"},
	},
}

var listEquivalencesTool = mcpsdk.Tool{
	Name: "list_equivalences",
	Description: `List all active Go equivalences (isomorphisms) that affect pattern matching.

Go equivalences automatically expand patterns to match semantically
equivalent code. For example, the pattern 'len(s) == 0' also matches
's == nil' for slice types because these are semantically equivalent.

Returns each equivalence with its name, description, and examples.

USE THIS TOOL WHEN: you want to understand what additional forms a pattern
might match, or to debug unexpected matches from equivalence expansion.`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"category": map[string]any{
				"type":        "string",
				"enum":        []string{"nil_checks", "error_patterns", "boolean_logic", "comparison", "slice_map", "all"},
				"description": "Filter equivalences by category. Default: \"all\".",
			},
		},
	},
}

// --------------------------------------------------------------------------
// 5. Advanced Analysis (Phase 4)
// --------------------------------------------------------------------------

var findGoroutineLeakTool = mcpsdk.Tool{
	Name: "find_goroutine_leak",
	Description: `Find goroutines that may never terminate, causing goroutine leaks.

Reports a go func() that holds an endless loop nothing can leave. A return,
a break, goto or continue that goes outside the loop, or a call that does not
come back (panic, os.Exit, runtime.Goexit, a logger's Fatal) leaves it.
Receiving from a channel does not: a loop around <-ticker.C runs for the
life of the program, which may be what was meant.

WHAT IT CATCHES:
  - for { work() } with no way out
  - for { <-ticker.C; work() } with no way out
  - break inside a select or switch, which leaves only the select or switch

WHAT IT DOES NOT CATCH:
  - A goroutine started on a named function or method: go w.run()
  - A goroutine blocked forever on a channel, a lock or a WaitGroup
  - A loop whose way out is never taken, such as a done channel nobody closes

USE THIS TOOL WHEN: reviewing concurrent code, investigating memory leaks,
or auditing goroutine lifecycle management.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
		},
	},
}

var findSQLInjectionTool = mcpsdk.Tool{
	Name: "find_sql_injection",
	Description: `Find potential SQL injection vulnerabilities where user-controlled strings
are concatenated into SQL queries instead of using parameterized queries.

WHAT IT CATCHES:
  - db.Query("SELECT ... " + userInput)
  - db.Exec(fmt.Sprintf("INSERT ... %s", userInput))
  - Any string concatenation or formatting into Query/Exec/QueryRow calls,
    also with a context before the query, as in pgx: conn.Exec(ctx, "..." + x)
  - Both direct and indirect concatenation patterns

WHAT IS SAFE:
  - db.Query("SELECT * FROM users WHERE id = ?", id) (parameterized)
  - db.Query(constantQuery)  (compile-time constant, joined ones included)
  - "LIMIT " + strconv.Itoa(n), fmt.Sprintf("LIMIT %d", n)  (a number)
  - db.Query("SELECT 1")     (string literal)

USE THIS TOOL WHEN: auditing code for SQL injection vulnerabilities,
reviewing database access patterns, or checking user input handling.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
			"use_taint_tracking": map[string]any{
				"type":        "boolean",
				"description": "If true, trace values from HTTP request inputs to SQL queries across function boundaries. More thorough but slower. Default: false.",
			},
		},
	},
}

var findRaceConditionTool = mcpsdk.Tool{
	Name: "find_race_condition",
	Description: `Find variables that a go func() closure shares with the function that
starts it, where one side writes and nothing orders the two.

WHAT IT CATCHES:
  - Variable, map or struct field used in a go func() closure and again
    after it in the same function, with at least one write
  - Loop variable captured by go func(), in modules before Go 1.22

WHAT IT DOES NOT CATCH:
  - A struct field locked in one method and used without the lock in another
    (find_unlocked_field looks for these)
  - A goroutine started on a named function or method: go w.run()
  - Goroutines that race only with each other, such as ones started in a loop
  - Package-level variables
  - A map, slice or pointer returned from under its lock

So zero findings does not mean the code is free of races. Run
'go test -race' as well: it catches any of these that the tests exercise.

USE THIS TOOL WHEN: reviewing code that starts goroutines with go func(),
including paths the tests don't reach.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
		},
	},
}

var findUnlockedFieldTool = mcpsdk.Tool{
	Name: "find_unlocked_field",
	Description: `Find struct fields that are written with the struct's mutex held and read
somewhere without it.

Expect to check each finding by hand. On real code about one field in four
was a race. The rest were mostly used by one goroutine only, or read when
nothing could write, which the code does not show. So this is not one of the
default rules: it runs when you ask for it.

WHAT IT REPORTS WRONGLY, among others:
  - A read in a callback that runs while its caller holds the lock, as in
    store.ReadWrite(func(tx) { tx.Read() })
  - A read of a value that an atomic has published: it is set under the lock
    once, then done is stored, and the read comes after done was loaded
  - A field that is set once, before other goroutines use the struct

WHAT IT CATCHES:
  - func (c *C) Get() int { return c.n }, when Set writes c.n under c.mu, or
    under c.cond.L of a sync.Cond
  - A read after the unlock, or on a path that did not take the lock
Each field is reported once, at its first unlocked read in an exported
function, with the number of others.

WHAT IT DOES NOT CATCH:
  - A field that is also written without the lock, outside a constructor
  - An unlocked read in an unexported function only
  - A map, slice or pointer returned from under its lock
  - A mutex that is not in the same struct as the field

Calling a function with the lock held counts as holding it when every call in
the package does, or when its name ends in Locked.

USE THIS TOOL WHEN: auditing a type that is meant to be safe for concurrent
use. To confirm a finding, write a test that runs the read and the write at
once, and run it with go test -race.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
		},
	},
}

var findContextMisuseTool = mcpsdk.Tool{
	Name: "find_context_misuse",
	Description: `Find places where context.Background() is used inside a function that
already receives a parent context, or where context.TODO() appears in
production code.

WHAT IT CATCHES:
  - Function has a context.Context parameter but calls context.Background()
  - context.WithCancel(context.Background()) where parent ctx is available
  - context.TODO() in non-test code (configurable)

NOT FLAGGED:
  - context.Background() inside a deferred cleanup, directly deferred or in
    a deferred closure, alone or as the parent of WithTimeout:
    defer func() { _ = tx.Rollback(context.Background()) }()
    A defer also runs when ctx was cancelled, and passing ctx there skips
    the cleanup exactly when it is needed; a detached context is the idiom.

WHY THIS MATTERS:
  Using context.Background() when a parent context is available breaks
  the context chain — the parent's cancellation, deadline, and values
  won't propagate. This causes goroutine leaks and timeout violations.

USE THIS TOOL WHEN: reviewing context usage patterns, investigating
timeout or cancellation issues, or enforcing context propagation rules.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
			"flag_todo": map[string]any{
				"type":        "boolean",
				"description": "If true (default), also flag context.TODO() usage. Set to false if TODO is acceptable in your codebase.",
			},
		},
	},
}

var findTaintFlowTool = mcpsdk.Tool{
	Name: "find_taint_flow",
	Description: `Trace data flow from untrusted sources (e.g., HTTP request parameters) to
sensitive sinks (e.g., SQL queries, command execution) across function
boundaries. This is the most powerful security analysis tool — it
understands the call graph and tracks values through function arguments,
returns, and assignments.

HOW IT WORKS:
  You specify a source type (where tainted data enters) and a sink function
  (where tainted data must not reach). The tool builds a call graph and
  traces values from source to sink, reporting any unsanitized flows.

  The result of a library call with a tainted argument counts as tainted, so
  a value that was escaped first is reported too: check the path. A value for
  a placeholder of an SQL query, as in db.Query("... $1", v), is not.

  A sink "package.Name" is the function, and each method of that name with the
  same signature: net/http.Get is also Client.Get, and not Header.Get. If the
  package has no such function (database/sql.Query), it is each method of that
  name. "package.Type.Name" is the method of one type.

EXAMPLES:
  Find HTTP request data flowing to SQL queries:
    source_type: "*net/http.Request"
    sink_function: "database/sql.Query"

  Find user input flowing to command execution:
    source_type: "*net/http.Request"
    sink_function: "os/exec.Command"

USE THIS TOOL WHEN: doing security audits, checking for injection
vulnerabilities, or tracing untrusted data flow.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"source_type": map[string]any{
				"type":        "string",
				"description": "Type of the taint source. Examples: '*net/http.Request', 'os.Args'",
			},
			"sink_function": map[string]any{
				"type":        "string",
				"description": "Function that should not receive tainted data. Format: 'package.Function', or 'package.Type.Method' for the method of one type. Examples: 'database/sql.Query', 'os/exec.Command', 'net/http.Client.Get'",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
		},
		Required: []string{"source_type", "sink_function"},
	},
}

var findCallSitesTool = mcpsdk.Tool{
	Name: "find_call_sites",
	Description: `Find all call sites of a function across the codebase using call graph
analysis. Unlike text search, this resolves interface method calls and
function values to find all places where a function might actually be
called at runtime.

This uses static call graph analysis — it can find calls through
interfaces, function values, and method sets that text search would miss.

EXAMPLES:
  Find all places Close() is called:
    function_pattern: "$x.Close()"

  Find all callers of a specific function:
    function_pattern: "processRequest($args...)"

USE THIS TOOL WHEN: understanding how a function is used, preparing for
refactoring, or auditing call patterns.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"function_pattern": map[string]any{
				"type":        "string",
				"description": "Pattern matching the function to find call sites for. Uses the same syntax as find_pattern.",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
			"algorithm": map[string]any{
				"type":        "string",
				"enum":        []string{"cha", "rta", "vta"},
				"description": "Call graph algorithm. 'cha' (default): fast, works on libraries. 'rta': more precise, needs main. 'vta': most precise, slowest.",
			},
		},
		Required: []string{"function_pattern"},
	},
}

var runPatternsTool = mcpsdk.Tool{
	Name: "run_patterns",
	Description: `Load and run rules from a .gcl pattern file. GCL files define reusable,
shareable patterns and rules for finding code issues.

A .gcl file contains named patterns (with optional type/name constraints)
and rules that compose them. Rules can:
  - Find simple pattern matches
  - Detect absence of a pattern within a scope (e.g., Open() without Close())
  - Check that a pattern appears within the same scope as another

GCL files can be specified directly by path or listed in the analyzed
project's .caliper.pxf (patterns = [...]), relative to that file.

USE THIS TOOL WHEN: you want to run pre-defined pattern rules from a .gcl
file, check a codebase against a reusable rule set, or apply custom
organization-specific code policies.`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"gcl_file": map[string]any{
				"type":        "string",
				"description": "Path to a .gcl file. If omitted, runs the .gcl files that patterns lists in the project's .caliper.pxf.",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
			"rule": map[string]any{
				"type":        "string",
				"description": "Run only this specific rule from the .gcl file (by name). If omitted, runs all rules.",
			},
		},
	},
}

var explainFindingTool = mcpsdk.Tool{
	Name: "explain_finding",
	Description: `Explain WHY a specific finding was reported at a given location.

Re-runs the analysis at the specified file and line, then returns
a human-readable trace showing the control-flow or data-flow path
that led to the finding, with source line annotations.

This helps verify true vs false positives by showing the exact
reasoning path: "here's where the value was assigned, here's the
path where it reaches the dereference without a nil check."

USE THIS TOOL WHEN: a finding seems surprising and you want to
understand the analyzer's reasoning, or when validating results
before acting on them.`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"file": map[string]any{
				"type":        "string",
				"description": "The file containing the finding.",
			},
			"line": map[string]any{
				"type":        "integer",
				"description": "The line number of the finding.",
			},
			"kind": map[string]any{
				"type":        "string",
				"description": "The finding kind to explain (e.g., 'nil_deref', 'lock_violation', 'resource_leak').",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to load. Defaults to current working directory.",
			},
		},
		Required: []string{"file", "line", "kind"},
	},
}

var checkInterfaceTool = mcpsdk.Tool{
	Name: "check_interface",
	Description: `Check whether a concrete type satisfies a given interface.

Reports missing methods and signature mismatches. Checks both T and *T.

EXAMPLES:
  Check if MyWidget implements fyne.Widget:
    type_name: "MyWidget"
    interface_name: "fyne.io/fyne/v2.Widget"

  Check if a type implements io.Reader:
    type_name: "mypackage.Buffer"
    interface_name: "io.Reader"

USE THIS TOOL WHEN: verifying interface contracts after refactoring,
checking if a type implements a framework interface, or auditing
interface compliance across a codebase.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"type_name": map[string]any{
				"type":        "string",
				"description": "Fully qualified concrete type name. Examples: 'MyWidget', 'mypackage.Config'",
			},
			"interface_name": map[string]any{
				"type":        "string",
				"description": "Fully qualified interface name. Examples: 'io.Reader', 'fyne.io/fyne/v2.Widget'",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to load. Defaults to current working directory.",
			},
		},
		Required: []string{"type_name", "interface_name"},
	},
}

var findSliceAppendRaceTool = mcpsdk.Tool{
	Name: "find_slice_append_race",
	Description: `Find slices shared across goroutines via append.

When multiple goroutines append to the same slice, the backing array
can be aliased or reallocated concurrently, causing silent data
corruption or lost elements. Unlike maps, concurrent slice append
does NOT panic — it silently corrupts.

WHAT IT CATCHES:
  - Slice declared outside a goroutine, appended inside the closure
  - var results []T; go func() { results = append(results, ...) }()

WHAT IS SAFE:
  - Slice declared inside the closure (local to the goroutine)
  - Slice passed as a parameter to the closure
  - Append protected by a mutex

USE THIS TOOL WHEN: reviewing concurrent code that collects results
from goroutines, or investigating intermittent data corruption.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
		},
	},
}

var findErrorSwallowTool = mcpsdk.Tool{
	Name: "find_error_swallow",
	Description: `Find explicitly discarded or silently dropped error return values.

This is the strict variant of find_unchecked_error: blank-id discards
are flagged by default, and severity is escalated to "error" when the
surviving non-blank value of a multi-return is used downstream
(dropped error there often masks a nil-deref risk).

Same infallibility allowlist and cleanup-path detector as
find_unchecked_error apply — known-safe patterns (bytes.Buffer.Write,
hash.Hash.Write, Close inside if-err blocks, etc.) won't fire.

WHAT IT CATCHES:
  - _ = f()              — explicit discard of error return
  - f, _ := os.Open(p)   — discarded error in multi-return; severity
                           escalates to "error" when f is used later
  - _, _ := f()          — both returns discarded

OPTIONAL (with include_dropped=true):
  - f.Close() in defer   — deferred error-returning call (commonly
                           intentional but sometimes hides issues)

USE THIS TOOL WHEN: auditing error handling, reviewing new code, or
enforcing "no ignored errors" policies.

Respects .caliper.pxf walking up from the analysis path.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides and infallible block apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
			"include_dropped": map[string]any{
				"type":        "boolean",
				"description": "If true, also flag calls where the error return is silently dropped (not assigned at all). Default: false.",
			},
		},
	},
}

var findDeferInLoopTool = mcpsdk.Tool{
	Name: "find_defer_in_loop",
	Description: `Find defer statements inside for/range loops.

A defer does NOT execute at the end of the loop iteration — it executes
when the enclosing function returns. This means every iteration adds a
deferred call, and none execute until the function exits. This causes
resource accumulation (file handles, locks, connections pile up).

WHAT IT CATCHES:
  - defer f.Close() inside a loop opening files
  - defer mu.Unlock() inside a loop acquiring locks
  - defer rows.Close() inside a loop querying a database

WHAT IS SAFE:
  - defer inside a closure called in a loop (closure creates its own scope)
  - defer in a helper function called from a loop

USE THIS TOOL WHEN: reviewing code that processes multiple resources in a
loop, or investigating resource exhaustion issues.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
		},
	},
}

// --------------------------------------------------------------------------
// 6. Cross-method lifecycle rules — type-scoped analyses (issue #8)
// --------------------------------------------------------------------------

var checkPairedCallsTool = mcpsdk.Tool{
	Name: "check_paired_calls",
	Description: `Check a type-scoped pairing rule: if a pattern matches in ANY method of a
type, a second pattern must match SOMEWHERE in that type's method set.
This is the cross-method complement to check_path_property — the two
halves of the pair live in different methods, so no within-one-function
path property can express it.

CLASSIC USE CASE (GUI toolkits): every Animation.Start() in a widget's
methods needs a reachable Stop() in a sibling method or in the widget's
renderer:
  first_pattern:  "$x.Start()"
  second_pattern: "$x.Stop()"

HOW PAIRING WORKS:
  - Matches of first_pattern are grouped by the receiver type of the
    method they appear in.
  - The search scope for second_pattern is that type's whole method set,
    plus (by default) the method sets of companion types constructed by
    its methods via composite literals — this covers the widget→renderer
    split, where Start lives on the widget and Stop in the renderer's
    Destroy.
  - When both patterns share a metavariable (the $x above) and the first
    match binds it to a field of the receiver (w.anim), pairing is by
    field identity: a Stop() on a DIFFERENT field does not pair. A match
    whose binding cannot be resolved to a field still pairs leniently,
    keeping false positives low.

Reports one finding per first-pattern match that has no pairing second
match. Suppress individual sites with //caliper:ignore.

USE THIS TOOL WHEN: enforcing lifecycle pairs across a type's methods —
Start/Stop, Open/Close, Subscribe/Unsubscribe, AddListener/RemoveListener.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"first_pattern": map[string]any{
				"type":        "string",
				"description": "Pattern whose match triggers the pairing requirement (e.g. \"$x.Start()\"). Same syntax as find_pattern.",
			},
			"second_pattern": map[string]any{
				"type":        "string",
				"description": "Pattern that must match somewhere in the type's method set (e.g. \"$x.Stop()\").",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
			"include_constructed": map[string]any{
				"type":        "boolean",
				"description": "Also search companion types constructed by the receiver type's methods (the widget→renderer link). Default: true.",
			},
		},
		Required: []string{"first_pattern", "second_pattern"},
	},
}

var findStaleCaptureTool = mcpsdk.Tool{
	Name: "find_stale_capture",
	Description: `Find fields captured (copied) in one method and never re-read in another,
over a type's whole method set.

CLASSIC USE CASE (GUI toolkits): a renderer that copies a widget's
exported slice field in CreateRenderer must re-read it in Refresh —
otherwise user mutations of the field after creation are invisible until
the renderer is rebuilt:
  capture_method: "CreateRenderer"
  reread_method:  "Refresh"

HOW IT WORKS:
  - For each type declaring capture_method, the tool collects fields of
    that type which the method copies into an assignment or composite
    literal (e.g. "&renderer{segments: w.Segments}").
  - The re-read scope is reread_method on the type itself and on any
    companion type constructed inside capture_method (the renderer).
  - A captured field never read in the re-read scope is reported. Types
    with no reread_method anywhere in scope are skipped entirely.
  - By default only EXPORTED fields are checked — those are the ones
    users of the type can mutate after creation.

USE THIS TOOL WHEN: auditing create/refresh or snapshot/sync method
pairs where stale copies of public state cause missed updates.

Respects .caliper.pxf walking up from the analysis path: its severity
overrides apply. Its rules list does not, since calling this tool is asking
for it.
`,
	InputSchema: mcpsdk.ToolInputSchema{
		Type: "object",
		Properties: map[string]any{
			"capture_method": map[string]any{
				"type":        "string",
				"description": "Name of the method that captures fields (e.g. \"CreateRenderer\").",
			},
			"reread_method": map[string]any{
				"type":        "string",
				"description": "Name of the method that must re-read captured fields (e.g. \"Refresh\").",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "Directory, with everything below it, or one .go file to analyze. Defaults to current working directory.",
			},
			"exported_only": map[string]any{
				"type":        "boolean",
				"description": "Only check exported fields. Default: true.",
			},
		},
		Required: []string{"capture_method", "reread_method"},
	},
}
