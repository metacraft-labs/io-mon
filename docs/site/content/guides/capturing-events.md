---
title: Capturing & Streaming Events
description: Event rendering modes (text, jsonl, binary) and event category filtering with interest tokens.
section: guides
order: 2
---

# Capturing & Streaming Events

`io-mon` writes a canonical `.iomon` depfile when the monitored command finishes. It can also render the observed events in a readable or machine-readable form. The rendering is made from the finished depfile after the command exits, so it carries exactly the events the depfile holds; it is not a live feed while the command runs.

---

## Streaming Modes

The `--events` option (aliased as `--format`) selects the rendering:

```bash
io-mon run --events <MODE> [options] -- <command>
```

Available modes:

- **`none` (Default)**: No rendering; the events are only in the depfile.
- **`text`**: Human-readable lines, one per event.
- **`jsonl`**: Newline-delimited JSON objects, for observability pipelines and log forwarders.
- **`binary`** / **`binary-stream`**: Raw binary event frames.

### Redirecting the Stream (`--event-stream`)

By default, `text` and `jsonl` streams are written to `stderr` so they do not interfere with the monitored command's standard output.

To write the rendered events to a separate file or named pipe (FIFO):

```bash
io-mon run --events jsonl --event-stream /tmp/events.jsonl --depfile build.iomon -- ninja
```

> **Important**: When using `binary` or `binary-stream`, `--event-stream PATH` is **mandatory** to prevent raw binary corruption of terminal output.

`io-mon` opens `--event-stream PATH` for writing after the command exits. A named pipe therefore needs a reader that is open by then: until one opens it, `io-mon run` waits and does not exit.

---

## Event Interest Filtering (`--interest`)

By default, `io-mon` captures all supported event types. If your consumer only cares about a subset of operations (for instance, tracking file writes for indexing, or process spawning for process trees), you can pass an explicit comma-separated list of interest tokens:

```bash
io-mon run --interest file-writes,proc -- ninja
```

### Supported Categories

| Token         | Captures                                                                             |
| :------------ | :----------------------------------------------------------------------------------- |
| `file-reads`  | File open/read operations (`open`, `read`, `pread`).                                 |
| `path-probes` | File existence checks, metadata queries and directory listings (`stat`, `lstat`, `access`, `readdir`). |
| `file-writes` | File creation, modification, truncation, and deletion (`write`, `unlink`, `rename`), including writes through a shared writable mapping (`mmap`). |
| `proc`        | Process lifecycle events (`fork`, `execve`, `spawn`, `exit`).                        |
| `lib`         | Dynamic library loading (`dlopen`, `LoadLibraryW`).                                  |
| `env`         | Environment variable accesses.                                                       |
| `entropy`     | Reads from random number sources (`/dev/urandom`, `getrandom`).                      |
| `ambient`     | Clock reads, hostname lookups, and host identity queries.                            |

A token selects record kinds, not system calls: the calls in parentheses are examples, and every call that produces a record of that kind is kept or dropped with it. Some records are kept whatever the interest set: event-loss markers, IPC connections and external-content channels, from which completeness is derived, and failed network connects and elided-participant counts. Process start, exec and spawn records are always captured and graded; leaving out `proc` removes them from the depfile only after grading.

### Filter Semantics & Safety

- **Omitting `--interest` means all categories**: If the flag is omitted or empty (`--interest ""`), `io-mon` captures everything. Forgetting the flag only costs slightly more capture work, never a missed dependency.
- **Completeness**: Leaving a category out is a request, not a loss, so it does not downgrade `mcComplete`. The depfile names the categories the capture recorded, and a consumer checks them with `observedInterestCovers` before it relies on the capture (see [The Completeness Guarantee](/getting_started/overview#the-completeness-guarantee)).
- **Validation**: Specifying only unknown tokens is refused with an error to prevent silent filtering mistakes. Unknown tokens alongside valid ones are ignored to support forward compatibility across `io-mon` versions.
- **Legacy spellings**: The older tokens are still accepted. `file` expands to `file-reads,path-probes,file-writes` and `nondet` to `env,entropy,ambient`; `proc` and `lib` are unchanged. `ipc` selects nothing, because IPC connections are always recorded whatever the interest set; a value naming only `ipc` is refused.
