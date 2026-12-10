# LIA · Log Investigation Agent

LIA is a local workspace for defensive log investigations. Import source files, find and group related records, verify evidence against the originals, and persist findings and classification decisions. The CLI and browser dashboard work without a model or API key. By default the workspace keeps a compact index and reads record text from the source files on demand.

## Build

Install Rust 1.88 or newer and a C++ build toolchain, then run:

```sh
cargo build --locked --release
cargo test --locked
```

The first build compiles embedded DuckDB and SQLite. The resulting `target/release/lia` (`lia.exe` on Windows) also contains the dashboard and default Markdown skills. DuckDB and SQLite run inside the application.

## Run an investigation

```sh
lia -w ./case scan ./logs
lia -w ./case inventory
lia -w ./case inspect-source 1
lia -w ./case index-source 2
lia -w ./case sources
lia -w ./case query --source 1 --text "authentication failed"
lia -w ./case read 42
lia -w ./case view
```

`scan` and `chat` register files without indexing their contents. A previously registered input that has disappeared is reported in `skipped_inputs` while discovery continues for available inputs. Use `inventory --path FRAGMENT` to find an inventory ID by a case-insensitive literal path fragment. The model's `inventory` tool and the dashboard accept the same filter. `inspect-source` reads the complete text and records SHA-256 for sufficiently small files (up to 2 KiB of original and displayed text). A small source can be reviewed without adding a record index. A model review is scoped to the inspected SHA-256, session, and objective. Use `inventory --session NAME --objective TEXT` to see reviews for that scope. `index-source` indexes one selected inventory entry. `import` explicitly indexes the files specified by path. Each indexed source version has a file SHA-256, evidence offsets, and stable record IDs.

Reimporting identical content refreshes a changed file fingerprint. When reading referenced text, LIA checks the original's file identity, size, and change times. If the fingerprint differs or is unavailable, it verifies the file's SHA-256 before returning text. For plain text and JSONL with ordinary line framing, LIA can verify that the old bytes are an exact prefix and index only appended records. A verified append preserves an existing archive exclusion. Reimporting a verified move with the same parsing options preserves source and record IDs and updates the evidence location. Replacements, shorter files, and uncertain record boundaries produce a new current revision. Historical records remain available by explicit source or record ID. `source archive ID` excludes a source from ordinary queries and `source restore ID` restores an eligible archived source. `findings --source ID` shows findings citing that indexed source.

Search is case-insensitive and literal. Add `--source`, `--id`, inclusive `--from`, exclusive `--to`, or `--timeline` to narrow the indexed scope. Use RFC3339 timestamps with explicit offsets. The index preserves nanosecond timestamps. During import, `--contains`, `--regex`, `--filename-contains`, `--since`, and `--until` constrain the imported subset. Check `complete`, `omitted`, `source_scope`, and `inventory_scope` before treating a negative search as conclusive. Results report truncated records, unknown field parses or timestamps, unavailable originals, and records filtered during indexing. Available matches are returned even when some originals are unavailable. The inventory distinguishes stale indexes, missing files, and intentional archival. To continue across a large result set, pass `next_after_id` to `query --after-id` with the same filters and sort order. `group --exact` excludes incomplete records. `group --field` keeps JSON values of different types in separate groups. `group --pattern` uses Rust regular expressions with ASCII shorthand classes and word boundaries. Select a fresh group key after upgrading when reusing a field or pattern selector. Previously frozen classifications retain their saved record membership. Normalized groups derive their keys on demand. Use `import --group-index` to precompute keys when the analysis needs repeated grouping.

`read` verifies the original SHA-256 in addition to displaying an evidence excerpt. Pass multiple record IDs or `--context N` to verify the selected and nearby records together. When a file has returned to a previously verified indexed version containing the cited record, `read` reports `verified_indexed`. If a plain original has grown, `verified_prefix` identifies evidence from an exact indexed prefix with its checked byte length. Dashboard evidence pages use one verified in-memory capture and show its verification time. The capture expires after five minutes or when it is replaced by another verification. The standalone dashboard permits concurrent CLI `read` commands. GZIP evidence offsets refer to the decompressed stream. Materialize a selected interval with `materialize SOURCE_ID --day YYYY-MM-DD` (UTC) or explicit `--from` and `--to` bounds. An exact historical version can supply the window when it includes every record that needs caching. Use `--max-bytes` and `--max-total-bytes` to bound cached text. `unmaterialize` accepts the same time window and verifies the original before freeing cached data. DuckDB can reuse freed space.

```sh
lia -w ./case classify set suspicious --text "authentication failed" \
  --reason "Failures require account verification" --evidence 42
lia -w ./case finding hypothesis "Unusual login activity" --evidence 42
lia -w ./case findings --source 1
lia -w ./case review-finding 1 confirm --reason "Independent record supports the finding"
lia -w ./case finding-reviews 1
lia -w ./case coverage
lia -w ./case state
```

Classifications retain a frozen set of matched record IDs, the selector, evidence, and actor. New classifications also record `selection_coverage` with exclusions such as filtered records or unknown timestamps. A stale or missing active original must be resolved before classifying its current source scope. An explicit record ID or a historical revision can still be used for decisions on indexed evidence. The newest applicable classification wins on overlapping records. Use `classify revise` or `classify undo` to change a decision with history intact. Earlier classifications may lack frozen membership and are identified as such.

Use `review-finding` to confirm, dismiss, or reopen a saved finding. The review records the actor, reason, and time alongside the finding's original provenance and evidence. `finding-reviews` lists the history with the newest decision first. Pass `next_before` to `findings --before` to continue in newest-first order while the investigation saves new findings.

Run `scan --web` or `view` to use the local dashboard. It shows discovered and indexed sources, current results, and partial progress. Dashboard counts and browsing stay available while the evidence reader verifies an original. When a scan finishes, its dashboard reopens the index read-only so a separate CLI can query or read evidence while the dashboard stays open. `export-report ID` writes a saved Markdown report to stdout.

## Optional model. Qwen4 via Polystrata

Use the API base URL and model ID reported by your Polystrata deployment. The interface expects OpenAI-compatible Chat Completions with tool calls. Set these after your model server is ready:

- `LIA_MODEL_ENDPOINT` to the OpenAI-compatible base URL, including its version prefix if applicable, or to the full `/chat/completions` URL
- `LIA_MODEL_ID` to the exact served model name

```sh
lia -w ./case chat --session analyst
lia -w ./case scan ./logs --session triage --objective "Review authentication failures"
```

A loopback endpoint can run without credentials. When the server requires authentication, set the key in an environment variable and pass its **name** with `--key-env` or `LIA_MODEL_KEY_ENV`. Non-loopback endpoints must use HTTPS and require `--allow-external`, which permits sending selected evidence excerpts and investigation context to that server. The model can query local records, load trusted skills, and save evidence-linked findings using structured tools. Model transcripts and tool results stay in the workspace for resuming named sessions. Use a local workspace and endpoint for sensitive logs.

LIA accepts streamed content and tool-call fragments and exposes tool-call and output-token limits. Ctrl-C or dashboard cancellation preserves findings, the completed tool results, and a partial report from the committed workspace state. Resume a scan with the same session and omit `--objective` to pick up its unfinished objective. Providing the same objective also resumes it. Legacy checkpoints can recover the original objective identity from the first trace for that turn. Enter `/resume` in chat to continue an unfinished turn in that session. If the latest tool exchange cannot fit, increase `--max-context-bytes` and resume to continue from its saved result. A model can use `case_state` to search earlier findings by title or body, retrieve an exact finding with its citations, or page open tasks. It can read long records by supplying the evidence tool's `next_offset` and `snapshot` to read the next part of the same verified capture. Its findings are saved immediately with model provenance and a pending-review status. Live Polystrata interoperability depends on the deployment's chat and tool-call configuration.

The model's `group` tool supports `field`, `pattern`, or `exact` and accepts `from` and `to` alongside `source` and `text`. To inspect a bucket, pass its `key_sha256` as `group` to `query` and copy the returned `group_scope` to preserve the grouping mode and filters. A `group` digest alone still selects a normalized group.

## Diagnostic traces

Each model-assisted scan and chat turn records a trace in the workspace's `traces.sqlite`. The existing conversation history still drives session resume. Trace records are for investigating how a run reached its result and where it stopped.

```sh
lia trace list
lia trace export 1 > .lia/trace-1.jsonl
```

The JSON Lines export starts with a `lia.trace` record containing the format version and run settings. Each event has a sequence number, UTC timestamp, elapsed time, and event kind. Match `model.request` to `model.response` by round, then use the call ID to pair `tool.start` and `tool.finish`. The response records HTTP status, timings, and whether the captured body was truncated. SSE processing can continue past the trace's captured prefix. In an SSE response, `stream_done` records the protocol end marker and `body_complete` records whether the HTTP body reached EOF. Model usage appears when the server reports it.

`run.context` captures the system and user prompts, advertised skill catalog, log index counts, and tool schemas. A loaded skill's body and hash appear in the result of the `skill` call. The `context` events identify which earlier turns fit in the next request. Responses and tool results retain their captured contents and distinguish parse errors, rejected tool calls, and results shortened for the next model request. An event body includes its byte count, format, and content as UTF-8 or hex for non-UTF-8 bytes. Version 2 associates the body with its run ID and event sequence. Earlier runs retain their version 1 export.

Traces are local and can include selected evidence and model output. Treat an export as part of the investigation data when sharing it. The trace omits authentication headers and redacts known model API key strings from captured fields. If sensitive content is reconstructed from SSE fragments, the trace keeps the redacted completion and marks the raw transport body as withheld. An interrupted process can leave an unfinished run whose prior committed events are still available.

For new runs, SQLite stores each captured body as part of its event. Bodies of at least 1 KiB use gzip when compression saves space. Smaller bodies are stored directly. The expanded JSON Lines export can be larger than the database.

## Extend log parsing and investigation skills

`lia init ./lia-config` exports built-in prompts and skills. Edit the copies and pass `--skill-dir ./lia-config` to explicitly trust that directory. The catalog reads skill metadata up front and loads Markdown bodies on demand. The system instructions and loaded skill content and hashes are included in the saved model history.

For unknown log formats, `--parser parser.json` accepts a declarative definition. For example:

```json
{
  "type": "regex",
  "pattern": "^(?P<time>[^ ]+) user=(?P<username>[^ ]+) (?P<action>.*)$",
  "timestamp_field": "time",
  "timestamp_format": "%+"
}
```

Other rule types are `delimited` (`delimiter` and `fields`) and `key_value`. A `record_start` regex can define multiline boundaries for plain text. Use `inspect --parser parser.json ./logs` to review samples and parse failures before importing.

## Storage and trust

A workspace holds `logs.duckdb` and `investigation.sqlite`. DuckDB stores the file inventory, selected record indexes, source revisions, and explicitly materialized text. SQLite persists decisions, history, and reports in WAL mode. An exclusive workspace lock coordinates log-index writers. While standalone `view` holds the log store open read-only, investigation commands can validate evidence through a separate read-only connection and save findings in SQLite. The dashboard Overview reads counters. Select Event groups to run a grouping query. The dashboard can request cancellation of a running scan. Investigation edits are made through the CLI or model tools. The query interface uses bound parameters and a fixed set of operators. Log data is rendered as text and treated as evidence by the model.

The methodology follows the investigation process described in [Vibe-Based Log Analysis](https://sumeshi.github.io/posts/works/vibe-based-log-analysis), including separating observations from hypotheses and preserving context and counterevidence.

## Storage and performance measurements

The following earlier measurements used precomputed normalized group keys and synthetic timestamped text logs on Linux x86-64 with a 4-vCPU quota and 32 GiB of RAM. DuckDB used 2 threads, a 512 MB buffer budget, and its bundled dev build. LIA, regex, regex-automata, and SHA-256 used dev builds with optimization level 3. Workspace sizes exclude the source files.

| Workload | Storage | Import | Peak process RSS | Workspace at exit |
| --- | --- | ---: | ---: | ---: |
| 256 MiB, 32,768 records | Previous full-text and parsed copies | 10.06 s | 1,049 MiB | 513.30 MiB |
| Same 256 MiB source | References | 2.67 s | 74 MiB | 1.55 MiB |
| 10 GiB, 1,310,720 records | References | 112.77 s | 178 MiB | 11.80 MiB |

A literal search for a record near the end of the 256 MiB source took 1.21 s with full copies and 2.65 s with references. Verifying that record against the original took 0.36 s and 0.38 s respectively. The 10 GiB source used 8 KiB records with repeated event shapes. Finding a literal match in the last record took 63.51 s. Looking it up by ID took 0.66 s, and verifying its bytes and original SHA-256 took 19.65 s. Workspace size depends on the number of records and the compressibility of index metadata.

Materializing a one-minute interval in the 256 MiB case added 15.50 MiB to the workspace for 1,920 selected records. Repeating the command added zero records. With the original moved away, the selected records retained their text and adjacent records stayed referenced.

With inventory-only scanning, 20,000 synthetic one-line files were registered in 1.13 s, using 2.01 MiB in the log database with zero indexed records. On a separate 100,000-record fixture with distinct normalized keys, the default index used 1.76 MiB and the opt-in group index used 5.01 MiB. These runs used the debug CLI.
