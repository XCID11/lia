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
lia inspect ./logs
lia --workspace ./case import ./logs
lia --workspace ./case sources
lia --workspace ./case group --limit 10
lia --workspace ./case query --text "authentication failed" --limit 20
lia --workspace ./case read 42
lia --workspace ./case view
```

`inspect` shows a bounded sample and the timestamp range in that sample. `import` processes plain text, CSV/TSV, JSONL, JSON objects or top-level arrays, and GZIP streams. It stores source paths and hashes, line numbers, byte spans, timestamp metadata, and a normalized-group digest per record. For GZIP, byte spans refer to the decompressed stream. `read` verifies the original SHA-256 before reading referenced evidence. Full verification requires a pass through the source. Use `read 42 --context 3` for nearby indexed records from the same source revision.

Keep originals available at their indexed paths for content searches, exact and field grouping, and evidence previews. During ordinary searches LIA checks the original size and modification time. Evidence verification and materialization check the full SHA-256. LIA still shows record coordinates, timestamps, normalized-group counts, and saved decisions if a referenced source is unavailable. If an operation needs unavailable text to evaluate a filter, LIA reports the incomplete result or explains why it cannot evaluate the scope.

Materialize the time window you are investigating. For example, `lia -w ./case materialize 1 --day 2026-10-01` stores text from source 1 for that UTC day. Pass inclusive `--from` and exclusive `--to` RFC3339 timestamps for a custom interval. Records outside the interval and records with unknown timestamps stay referenced. Caching a window preserves record IDs, import batches, and evidence links. Use `sources` to find source IDs and see how many records have stored text. The cached window remains searchable when its original is unavailable, provided the search is scoped to that source and window. `read` reports the original's verification status separately.

Search is case-insensitive and literal. Add `--source`, `--id`, inclusive `--from`, exclusive `--to`, or `--timeline` for a chronological view of records with known timestamps. Use RFC3339 timestamps with explicit offsets. During import, `--contains`, `--regex`, `--filename-contains`, `--since`, and `--until` constrain the imported subset. Counters indicate filtered, parse-failed, unknown-time, and oversized records. Record excerpts and query pages indicate when output is truncated.

Group by normalized message, exact captured text (`--exact`), a parsed top-level value (`--field username`), or a regex match (`--pattern 'status=[0-9]+'`). Filter records with `query --group <key_sha256>`, adding the same grouping option if it used a custom mode. Split a normalized bucket with `group --group <key_sha256> --field username`. Inspect representative evidence and split a group before making a decision.

```sh
lia -w ./case classify set suspicious --text "authentication failed" \
  --reason "Failures require account verification" --evidence 42
lia -w ./case finding hypothesis "Unusual login activity" --evidence 42
lia -w ./case todo add "Check whether affected accounts have active sessions"
lia -w ./case coverage
lia -w ./case state
```

Classifications retain the selector, evidence, actor, and highest import batch at decision time. When active decisions overlap, the most recent applicable decision wins. Use `classify revise` or `classify undo` to change a decision with history intact. A file imported again with identical bytes and parsing or filter options is skipped. A changed file or different import options creates a source revision, so overlapping imports can contain duplicate events.

`scan` performs offline triage, saves a Markdown report, and keeps classifications for analyst review. Add `--web` to observe or cancel the scan from the dashboard and keep the dashboard running afterwards. `view` loads an existing workspace and uses an already-running dashboard for that workspace when available. The default address is `http://127.0.0.1:3000`. `chat` supports local commands including `/search`, `/groups`, `/read`, and `/state`. `export-report ID` writes the saved Markdown to stdout.

## Optional model. Qwen4 via Polystrata

Use the API base URL and model ID reported by your Polystrata deployment. The interface expects OpenAI-compatible Chat Completions with tool calls. Set these after your model server is ready:

- `LIA_MODEL_ENDPOINT` to the OpenAI-compatible base URL, including its version prefix if applicable, or to the full `/chat/completions` URL
- `LIA_MODEL_ID` to the exact served model name

```sh
lia -w ./case chat --session analyst
lia -w ./case scan ./logs --session triage --objective "Review authentication failures"
```

A loopback endpoint can run without credentials. When the server requires authentication, set the key in an environment variable and pass its **name** with `--key-env` or `LIA_MODEL_KEY_ENV`. Non-loopback endpoints must use HTTPS and require `--allow-external`, which permits sending selected evidence excerpts and investigation context to that server. The model can query local records, load trusted skills, and save evidence-linked findings using structured tools. Model transcripts and tool results stay in the workspace for resuming named sessions. Use a local workspace and endpoint for sensitive logs.

LIA accepts streamed content and tool call fragments, ignores separate reasoning content, and provides deadline, tool call, and output-token limits. The integration can be tested with a local fixture. Live Polystrata interoperability depends on the deployment's chat and tool-call configuration.

## Diagnostic traces

Each model-assisted scan and chat turn records a trace in the workspace's `traces.sqlite`. The existing conversation history still drives session resume. Trace records are for investigating how a run reached its result and where it stopped.

```sh
lia trace list
lia trace export 1 > .lia/trace-1.jsonl
```

The JSON Lines export starts with a `lia.trace` record containing the format version and run settings. Each event has a sequence number, UTC timestamp, elapsed time, and event kind. Match `model.request` to `model.response` by round, then use the call ID to pair `tool.start` and `tool.finish`. The response records HTTP status, timings, and whether the body was truncated. In an SSE response, `stream_done` records the protocol end marker and `body_complete` records whether the HTTP body reached EOF. Model usage appears when the server reports it.

`run.context` captures the system and user prompts, advertised skill catalog, log index counts, and tool schemas. A loaded skill's body and hash appear in the result of the `skill` call. The `context` events identify which earlier turns fit in the next request. Responses and tool results retain their captured contents and distinguish parse errors, rejected tool calls, and results shortened for the next model request. An event body includes its byte count, format, and content as UTF-8 or hex for non-UTF-8 bytes. Version 2 associates the body with its run ID and event sequence. Earlier runs retain their version 1 export.

Traces are local and can include selected evidence and model output. Treat an export as part of the investigation data when sharing it. The trace omits authentication headers and redacts known model API key strings from captured fields. An interrupted process can leave an unfinished run whose prior committed events are still available.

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

A workspace holds `logs.duckdb` and `investigation.sqlite`. DuckDB owns the reference index, committed import batches, and any explicitly materialized text. SQLite persists decisions, history, and reports in WAL mode. An exclusive workspace lock prevents another LIA process from writing during a scan or local view. The local dashboard reads state while a batch is in progress. The dashboard can request cancellation of a running scan. Investigation edits are made through the CLI or model tools. The query interface uses bound parameters and a fixed set of operators. Log data is rendered as text and treated as evidence by the model.

The methodology follows the investigation process described in [Vibe-Based Log Analysis](https://sumeshi.github.io/posts/works/vibe-based-log-analysis), including separating observations from hypotheses and preserving context and counterevidence.

## Storage and performance measurements

These measurements used synthetic timestamped text logs on Linux x86-64 with a 4-vCPU quota and 32 GiB of RAM. DuckDB used 2 threads, a 512 MB buffer budget, and its bundled dev build. LIA, regex, regex-automata, and SHA-256 used dev builds with optimization level 3. Workspace sizes exclude the source files.

| Workload | Storage | Import | Peak process RSS | Workspace at exit |
| --- | --- | ---: | ---: | ---: |
| 256 MiB, 32,768 records | Previous full-text and parsed copies | 10.06 s | 1,049 MiB | 513.30 MiB |
| Same 256 MiB source | References | 2.67 s | 74 MiB | 1.55 MiB |
| 10 GiB, 1,310,720 records | References | 112.77 s | 178 MiB | 11.80 MiB |

A literal search for a record near the end of the 256 MiB source took 1.21 s with full copies and 2.65 s with references. Verifying that record against the original took 0.36 s and 0.38 s respectively. The 10 GiB source used 8 KiB records with repeated event shapes. Finding a literal match in the last record took 63.51 s. Looking it up by ID took 0.66 s, and verifying its bytes and original SHA-256 took 19.65 s. Workspace size depends on the number of records and the compressibility of index metadata.

Materializing a one-minute interval in the 256 MiB case added 15.50 MiB to the workspace for 1,920 selected records. Repeating the command added zero records. With the original moved away, the selected records retained their text and adjacent records stayed referenced.
