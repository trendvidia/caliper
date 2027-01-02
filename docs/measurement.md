# How well the checks do on real code

`go run ./internal/measure` plants known bugs in six public modules and counts
which of them the tools find. It takes about two minutes. `-v` prints each bug
and finding, and `-tool find_nil_deref` measures one tool.

The modules are mcp-go v1.7.0, pgx v5.12.0, dbus v5.2.2, smithy-go v1.28.7,
compress v1.19.1 and x/mod v0.43.0. Each bug is a change to one place in a
function that was published, such as a `defer mu.Unlock()` taken out. There are
up to 15 of a kind in a module. Changes that do not compile are left out.

## Planted bugs

Measured on 2027-01-02, and again for #103 to #106 and #108. *Already* counts the changed functions that the tool
reported before the change too.

| Tool | Planted bug | Planted | Found | Already |
|---|---|---:|---:|---:|
| `find_lock_violation` | deferred unlock removed | 56 | 56 | 2 |
| `find_lock_violation` | unlock before a return removed | 17 | 17 | 0 |
| `check_paired_calls` | only unlock of a mutex removed | 9 | 7 | 0 |
| `check_path_property` | deferred unlock removed | 55 | 55 | 0 |
| `find_taint_flow` | request path passed to a function | 8 | 8 | 0 |
| `find_resource_leak` | deferred `Close` removed | 14 | 13 | 0 |
| `find_unchecked_error` | error check removed | 82 | 82 | 5 |
| `find_error_swallow` | error check replaced by `_ =` | 82 | 82 | 5 |
| `find_nil_deref` | error check before use removed | 30 | 30 | 0 |
| `find_goroutine_leak` | way out of a loop removed | 3 | 3 | 0 |
| `find_goroutine_leak` | endless goroutine added | 90 | 90 | 0 |
| `find_sql_injection` | string parameter added to a query | 15 | 15 | 0 |
| `find_race_condition` | variable also written in a goroutine | 77 | 76 | 0 |
| `find_unlocked_field` | lock of a getter removed | 17 | 17 | 0 |
| `find_context_misuse` | `ctx` replaced by `context.Background()` | 53 | 51 | 2 |
| `find_slice_append_race` | append in a loop moved to a goroutine | 88 | 88 | 0 |
| `find_defer_in_loop` | call in a loop deferred | 25 | 25 | 0 |

## Findings in the published code

A person or an assistant has to read these; here Claude did. "Wrong" means that
the code does not have the fault that the tool names.

| Tool | Findings | Wrong | Notes |
|---|---:|---:|---|
| `find_resource_leak` | 2 | 0 | Asked only for the functions called in the planted places. 21 and 19 before #103 |
| `find_sql_injection` | 1 | 0 | A type name in the query of a test helper |
| `find_nil_deref` | 3 | 1 | An interface method that always returns a function. 10 and 9 before #105 |
| `find_context_misuse` | 5 | 0 | 16 and 12 before #106. In most of them a new context is used on purpose |
| `find_unlocked_field` | 10 | 6 | No race seen in these; 4 look real. The description of the tool names the safe cases |
| `find_race_condition` | 2 | 2 | Ordered by a channel or a mutex |
| `find_lock_violation` | 5 | 0 | Blocking calls under a lock, all on purpose |
| `find_defer_in_loop` | 1 | 0 | |
| `find_unchecked_error`, `find_error_swallow` | 234 each | 0 of 19 read | Many are ignored on purpose |
| others | 0 | | |

`find_taint_flow` is not in this table. It was asked about functions such as
`http.Error`, where a flow is not a fault.

The missed leak is a connection that is passed to a client, which the tool takes
as handed over.

`find_resource_leak` was changed with these modules at hand, so it was also run
on other code: caliper, x/net and parts of the standard library. Of 219 places
that open a file, a connection or a reader, it reports two. One is a file that is
never closed, and one is a `gzip.Reader`, for which that does no harm.

`find_nil_deref` was also run on code that it was not changed with: x/net and
parts of the standard library. It reports three places. In one the value is used
before the error is looked at. In the other two the function promises a value
also with an error, which the tool cannot know.

The two places that `find_context_misuse` misses are in a function without a
context parameter, and in one whose name starts with `Test`.

## What this does not show

- The bugs are simple, and of the kind that each tool is for. A high count means
  that a tool works on real code, and not that it finds every bug.
- Three kinds add code and do not change what was there: the endless goroutine,
  the write in a goroutine, and the append. They are easier to find.
- Not measured: `find_stale_capture`, as none of the modules has a pair of
  methods it is for; `run_patterns`, which runs the rules of a project; and the
  tools that answer a question, such as `find_call_sites`.
