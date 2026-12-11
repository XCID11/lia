# LIA · Log Investigation Agent

LIA is a local workspace for defensive log investigations. The bundled Pi terminal interface drives model-assisted investigations against a Rust Core. Offline commands and the dashboard work without a model or API key. The workspace keeps a compact index and reads log text from the originals on demand.

## Install or build

Extract the distribution ZIP and run `./lia`. It bundles Pi 1.9.0, Node.js, the LIA Extension, standard Skills and the dashboard. The target machine needs no separate Pi, Node.js or npm installation. The ZIP builder supports Linux and macOS on x64 and arm64. The Linux x64 package was exercised with the bundled runtime and an empty `PATH`.

For Windows x64, download the ZIP from the **Artifacts** section of a successful **Windows x64 ZIP** run in GitHub Actions. Extract it and open the `lia-…-windows-x64` folder. Run `.\lia.exe --help` in PowerShell. The workflow builds the x64 MSVC executable and tests the extracted package with a loopback mock API before uploading the ZIP.

```sh
./lia -w ./case chat ./logs
./lia -w ./case view
```

The second command prints the dashboard link for the running case. Open that link locally. The same case can use the Pi terminal and dashboard concurrently.

For development, install Rust 1.88 or newer and a C++ toolchain. `scripts/package-lia.sh --prepare` installs the pinned Pi runtime next to the source. `scripts/package-lia.sh` builds a release ZIP using the lockfiles and a verified Node.js archive. `cargo test --locked` also runs the offline workflow tests.

## Run an investigation

```sh
lia -w ./case scan ./logs
lia -w ./case scan ./logs --index --contains "authentication" --web
lia -w ./case inventory
lia -w ./case inspect-source 1
lia -w ./case index-source 2
lia -w ./case sources
lia -w ./case query --source 1 --text "authentication failed"
lia -w ./case read 42
lia -w ./case view
```

`scan` and `chat` register files without building a record index by default. This keeps discovery inexpensive for directories containing many small files. Use `scan --index` for offline indexing with the supplied parser and filters. It commits by file and reports what remains pending when interrupted. Repeat the scan to continue. It skips already committed files whose complete native fingerprints and import options still match. A previously registered input that has disappeared is reported in `skipped_inputs` while discovery continues for available inputs. Use `inventory --path FRAGMENT` to find an inventory ID by a case-insensitive literal path fragment. The model's `inventory` tool and the dashboard accept the same filter. `inspect-source` reads the complete text and records SHA-256 for sufficiently small files (up to 2 KiB of original and displayed text). A small source can be reviewed without adding a record index. A Pi no-finding review is scoped to the inspected SHA-256, conversation, and explicit objective. A different objective requires another inspection. `index-source` indexes one selected inventory entry. `import` explicitly indexes the files specified by path. Each indexed source version has a file SHA-256, evidence offsets, and stable record IDs.

Adding an import scope to a verified original with compatible parsing keeps previous ranges searchable. Overlapping records retain their evidence IDs. Use `--replace-scope` or the Pi tool's `replace_scope` to switch the current index to the new selection. A replaced original or incompatible parser also creates a new current source. `scope_replacements` reports these changes, and exact historical IDs remain available. `filtered_records` counts the complement of the combined index.

Use `lia -w ./case sources --source ID` or `lia_sources` with `source` to page through the saved import conditions for one indexed source. Each entry includes the indexed revision and any inclusive `from`, exclusive `to`, literal, or regex filters. An `earlier_revision` entry describes the saved earlier bytes, which can leave later appended records outside that selection.

Reimporting identical content refreshes a changed file fingerprint. When reading referenced text, LIA checks the original's file identity, size, and change times. If the fingerprint differs or is unavailable, it verifies the file's SHA-256 before returning text. For plain text and JSONL with ordinary line framing, LIA can verify that the old bytes are an exact prefix and index only appended records. A verified append preserves an existing archive exclusion. Reimporting a verified move with the same parsing options preserves source and record IDs and updates the evidence location. Replacements, shorter files, and uncertain record boundaries produce a new current revision. Historical records remain available by explicit source or record ID. `source archive ID` excludes a source from ordinary queries and `source restore ID` restores an eligible archived source. `findings --source ID` shows findings citing that indexed source.

Search is case-insensitive and literal. Add `--source`, `--id`, inclusive `--from`, exclusive `--to`, or `--timeline` to narrow the indexed scope. Use RFC3339 timestamps with explicit offsets. The index preserves nanosecond timestamps. During import, `--contains`, `--regex`, `--filename-contains`, `--since`, and `--until` constrain the imported subset. Check `complete`, `omitted`, `source_scope`, and `inventory_scope` before treating a negative search as conclusive. Results report truncated records, unknown field parses or timestamps, unavailable originals, and records filtered during indexing. Available matches are returned even when some originals are unavailable. The inventory distinguishes stale indexes, missing files, and intentional archival. To continue across a large result set, pass `next_after_id` to `query --after-id` with the same filters and sort order. `group --exact` excludes incomplete records. `group --field` keeps JSON values of different types in separate groups. `group --pattern` uses Rust regular expressions with ASCII shorthand classes and word boundaries. Select a fresh group key after upgrading when reusing a field or pattern selector. Previously frozen classifications retain their saved record membership. Normalized groups derive their keys on demand. Use `import --group-index` to precompute keys when the analysis needs repeated grouping.

Within one indexed source, `query --source 1 --local-timeline --local-from 2026-10-01T02:00:00 --local-to 2026-10-01T04:00:00` searches the recorded wall clock. `group --source 1 --local-interval hour` aggregates that clock. Local bounds have no offset, and the end is exclusive. Results distinguish original timestamp text, local datetime, and UTC. Existing indexes backfill local time from stored text where possible.

Use `--where JSON` on the CLI or `where` in a Pi selector for `and`, `or`, `not`, literal text, regex, and typed field conditions. A failed parse or incomplete original can leave the result of a predicate unknown, including when it is negated.

Use `sources --source ID --timeline` or `lia_sources {source: ID, timeline: true}` for indexed time minima and maxima, first and last record timestamps in file order, ordering reversals, and unknown counts for both UTC and local time.

```sh
lia -w ./case query --where '{"op":"and","terms":[{"op":"field","field":"action","value":"login_failed"},{"op":"field","field":"username","value":"alice"}]}'
lia -w ./case group --fields username,src_ip --where '{"op":"field","field":"action","value":"login_failed"}'
lia -w ./case group --interval hour
```

Group by two to four fields together or by UTC minute, hour, or day. A group result's `bucket_scope` describes the original search and grouping. Add a row's `key_sha256` to that object and pass it as `--within JSON` to `query`, `group`, or `classify set`. You can add `--where` for exceptions or use `group` with another grouping mode to see a distribution within the same bucket.

Use `--classification unreviewed,undetermined` to search, group, or classify records with either of those states. Pi accepts the same list as `classification` on `lia_query`, `lia_group`, or the selector for `lia_count`, `lia_classify`, and `lia_export_records`. The newest active decision determines each record's state. `unreviewed` is the set with no applicable decision. Filters combined with `within` narrow the inherited states. If an applicable legacy decision's members cannot be recovered, the state filter returns an error instead of guessing.

Pass `value_json` to send a large integer or another typed JSON value through Pi without rounding in JavaScript. For example, use `{"op":"field","field":"filetime","value_json":"133800000000000001"}` for an exact numeric match. To match a JSON string, include the JSON quotes inside `value_json`. Supply one of `value` or `value_json` for each field predicate.

Pi query results use `parsed_fields_json` for parsed objects containing integers outside JavaScript's safe range. Import previews use `fields_json` for the same purpose. These values are JSON text so the digits stay exact, and the existing excerpt size limits still apply.

`read` verifies the original SHA-256 in addition to displaying an evidence excerpt. Pass multiple record IDs or `--context N` to verify the selected and nearby records together. When a file has returned to a previously verified indexed version containing the cited record, `read` reports `verified_indexed`. `verified_prefix` identifies evidence from an exact indexed part of the same plain original, with its checked byte length. If newer bytes have changed, one sequential pass can still verify an earlier indexed prefix for records selected from that extent. Dashboard evidence pages use one verified in-memory capture and show its verification time. The capture expires after five minutes or when it is replaced by another verification. GZIP evidence offsets refer to the decompressed stream. Materialize a selected interval with `materialize SOURCE_ID --day YYYY-MM-DD` (UTC) or explicit `--from` and `--to` bounds. An exact historical revision or a verified prefix of a growing plain original can supply the window when it covers every record that needs caching. Use `--max-bytes` and `--max-total-bytes` to bound cached text. `unmaterialize` accepts the same time window and verifies the original before freeing cached data. DuckDB can reuse freed space.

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

For a group classification from Pi, `lia_classify` with `action: "preview"` returns the exact affected count, representative evidence, and a review token. After checking that the evidence supports the proposed scope, use the same selector and token with `action: "set"` and cite the representative IDs. Up to three matches can be classified directly when every matched record is cited.

Use `review-finding` to confirm, dismiss, or reopen a saved finding. The review records the actor, reason, and time alongside the finding's original provenance and evidence. `finding-reviews` lists the history with the newest decision first. Pass `next_before` to `findings --before` to continue in newest-first order while the investigation saves new findings.

Start the dashboard with `scan --web`, `chat`, or `view`. A dashboard started by `scan --web` stays open after the offline work finishes. Use the link printed by LIA to authenticate the browser. `view` reuses an active case's dashboard. Other commands that open the same case DB report a busy case until the active Core exits.

Use **Stop server** to end a standalone `lia view`. In a dashboard opened by `chat`, `investigate --web`, or `scan --web`, the terminal command controls the server lifecycle. Closing the browser leaves the terminal command running.

**Timeline** shows time-bucket counts, active classifications, and a record grid. It uses UTC by default. Select one indexed source to search and chart its local clock, including records whose UTC offset is unknown. Select a time bucket to narrow the grid or Shift-click to extend the range. Use record order to include records without a usable timestamp. **Files** lists discovered inputs and indexed files together, with recorded hashes, previous revisions, and saved import scopes in the side pane. **Groups** starts with normalized message text and supports selecting fields by JSON Pointer. Open a group to inspect its matching records in Timeline.

`reports` lists saved reports and `export-report ID` writes Markdown to stdout. Use `todo list --status open`, `todo show ID`, and `todo history ID` to retrieve tasks and their decisions. `activity` shows saved operations and their outcomes. Findings, reports, ToDo lists, and activity expose cursor pagination.

## Configure Pi and Polystrata

`lia chat` starts the bundled Pi terminal interface and shows its dedicated profile directory. Use Pi's `/login`, `/model`, and `/resume` commands to manage provider authentication, choose a model, and revisit a case conversation. The most recent case conversation opens by default. Pi writes conversations under the case's `pi-sessions/` and starts in its `work/` directory. A new branch or conversation still sees the current case DB.

The packaged executable uses its adjacent `config/` directory for `auth.json`, `models.json`, `settings.json`, `skills/`, and `prompts/`. The bundled runtime lives in `pi/`. Set `LIA_PI_PROFILE` to an absolute path to keep using an existing dedicated profile or select one on another drive. Source builds use the OS profile default, `$XDG_CONFIG_HOME/lia/pi` or `~/.config/lia/pi` on Linux and `%LOCALAPPDATA%\LIA\pi` on Windows. Only explicitly named model-key variables with the `LIA_PI_KEY_` prefix are carried into Pi. The launcher isolates Pi's settings, auth files, project context, and skills from a normal Pi installation.

For Qwen4 via Polystrata, use the endpoint and exact served model ID from your deployment. Save the following in the dedicated profile's `models.json` and choose the model from `/model`. `LIA_PI_KEY_POLYSTRATA` can be supplied in the parent environment when the endpoint requires a key.

```json
{
  "providers": {
    "polystrata": {
      "baseUrl": "https://your-polystrata-host/v1",
      "api": "openai-completions",
      "apiKey": "$LIA_PI_KEY_POLYSTRATA",
      "models": [{ "id": "your-served-qwen4-model-id" }]
    }
  }
}
```

The chosen model receives the bounded investigation context and excerpts that it requests through LIA tools. On compaction, LIA builds a checkpoint of up to 3 KiB from the objective, saved Finding and ToDo IDs, and recent evidence references. Saved details remain in the case database and can be retrieved on demand. Keep sensitive cases on an appropriate endpoint. Live Polystrata compatibility depends on the deployment's streaming and tool-call configuration.

Use `investigate` to run one prompt through Pi in print mode. This continues the case's most recent conversation and checks that Pi saved a new report. `--web` keeps the authenticated dashboard open after the run. Use `scan` for model-free discovery and indexing.

`investigate` exits with `0` after normal completion with a new report, `1` for execution failures, `2` when the model reaches its output token limit, stops with an empty or reasoning-only reply, or finishes without a new report, and `130` when the investigation is interrupted. Closing the dashboard after the investigation finishes preserves its exit code. Findings, tasks, and drafts saved before interruption remain available on resume.

In the source checkout, generate reproducible synthetic cases with expected evidence and verdicts using `python3 scripts/eval-investigations.py /tmp/lia-eval`. The optional evaluation run records citations, classification accuracy, duration, tool calls, and provider-reported tokens. [Evaluation instructions](scripts/eval-investigations.md)

```sh
lia -w ./case investigate ./logs --prompt "Investigate unusual authentication events" --web
```

### Investigate from Pi

Ask Pi to list inputs, sample specific files and try parser settings before indexing. The evidence IDs in search and group results lead to verified original text and nearby records. Pi can pass a returned `bucket_scope` with the group's `key_sha256` to `within`, then apply a further `where` filter or group again using `fields` or `interval`. The count tool reports the number of indexed matches with coverage information. Ask Pi to save supported findings and next steps, and to group and classify the relevant records with a reason. Updating a finding preserves its original citations and past decisions. The case tools distinguish unindexed inputs, excluded and unparsed records, omitted timestamps and unavailable originals.

Use the native parser when it already reads the timestamp correctly. `lia_preview_import` compares a proposed format against supported native clocks and reports what the sample could verify. Indexing rejects conflicting interpretations. A parsed local time without an offset is reported separately from a timestamp that failed to parse.

Pass `fields` to `lia_query` or `lia_read` to get selected values from a record. Use literal top-level field names or JSON Pointers for nested fields. A null value, a missing field, and an unavailable record are reported separately. Copy the `E` reference from a result into `lia_read`. For UTC order use `sort: "timestamp"` with `from` or `to` bounds. Within one source use `sort: "local_timestamp"` and `local_from` or `local_to`, or `local_interval` in `lia_group`. Use `lia_sources {source: ID, schema: true}` for sampled field names, types, examples, and parser settings. Pass nested group paths in `paths`.

Field diagnostics describe individual filter terms and grouping fields. CSV headers and declared fields can establish absence where the schema is known. Diagnostic samples from variable schemas describe only their observations. Use the suggested `lia_sources` call to verify names and types. Read-time `decode_json` exposes values for inspection and report checks.

Count and Group save bounded measurements by default. Pass `save: false` for a live-only aggregate, or `save: true` to save a Query page. Captures preserve the selector, capture time, window, and coverage. Reopen one with `lia_case_state {query_id: ID}`, or use `queries: true` to find it by a short selector preview and count basis. Attach its ID in a Finding's `query_ids` or cite it in a report as `[Q3]`. Compare the saved selector with the claim, and check whether the collection could have recorded the event before interpreting a zero.

Use `lia_count` with `patterns` to count up to 12 literal keywords in one pass through the selected records. It returns a separate count and a representative evidence reference for each keyword. A record can contribute to more than one keyword.

With `capture: true`, `lia_group` ranks up to 40 buckets once and pages through those results for five minutes. Continue with the returned `snapshot` and `next_offset`. Counts and coverage reflect `captured_at`. Representative labels are read when displayed, and a new search or classification resolves the selected bucket against current evidence.

Group keeps matching records, grouped records, records excluded from grouping, and total groups in the measured scope separate. `capture_range` gives the saved half-open range with groups before and after it when known. Older measurements can show unknown totals. Reopening a saved Q shows available measurement inserts and `capture_row` numbers for reporting.

For repeated searches of a short interval, ask Pi to use `lia_materialize` on an indexed source and a UTC day or RFC3339 range. `lia_unmaterialize` frees the cached text for that window once the original passes verification. Both report record counts and byte totals.

Use `lia chat --report-dir DIRECTORY` to select an existing export directory. The default is `reports/` in the case. Read the `reporting` skill, then save a Markdown draft under `work/` with `lia_work_write`. Copy actual Finding, evidence, and saved measurement IDs into bracketed citations such as `[F12]`, `[E42]`, and `[Q3]`. Use code spans for literal IDs. Bare citation-like tokens may produce warnings. Explicit malformed citations block review and require correction using actual case references. The Core publishes to the same relative path in the report directory after review. When reporting no findings, pass `no_findings: true` and describe the checked scope and limits.

A failed publication keeps the draft available for editing or retry. Use `lia_case_state {report_review: {path: "draft.md"}}` to compare the draft with its citations. Choose evidence `fields` or give explicit `checks` with `evidence_id`, `field`, and a typed `equals` value. For JSON encoded inside a string, specify the string's JSON Pointer in `decode_json` and the decoded field in `fields` or a check. Continue with the same path and `snapshot`, using `next_offset` as `offset` until a page returns `review_token`. Pass that token to `lia_finalize_report`. Changes to the draft or a cited Finding, or restarting LIA, require a new review. The investigator evaluates narrative claims.

For a local correction, pass `replace: {old, new}` and the current SHA-256 to `lia_work_write`. The old text must occur exactly once. Use `append: true` to add a section.

Put `{{lia:count Q3}}` or `{{lia:table Q8 rows=2,5}}` on its own line between blank lines to insert values from a saved measurement. Table rows are numbered from one within the capture. The reviewed and published Markdown use the same expanded text, and the evidence JSON records its body SHA-256. To add a few explicit checks after finishing the review, pass `add_checks: true`, the existing `path` and `snapshot`, and the additional checks without an offset.

The published Markdown names its companion `.evidence.json` receipt. New receipts record targeted evidence IDs, fields, expected values, and results in `mechanical_review.checks`. `mechanical_review.check_count` is zero when no checks were requested. The receipt also preserves each cited Finding's kind and body at publication and captured measurements for saved queries. LIA compares original availability at review and publication, warns about changes, and records both states. Reports may be published with documented original unavailability. Open the receipt from the dashboard or use `export-report ID --evidence`. The record export tool writes bounded JSONL pages under `work/` with evidence IDs, indexed SHA-256, original positions, and excerpt availability.

## Diagnostics and recovery

The case keeps prompts, tool arguments and results, the loaded Skill content, and model output in the Pi session history. `investigation.sqlite` records decisions and operation receipts with their inputs, status, timings, and result or failure. Mutating tools use operation IDs. A repeated request with the same ID returns the saved result. An interruption during a cross-store operation can leave an uncertain receipt. Check the recorded state before issuing another update. Escape in Pi or Cancel operation in the dashboard requests cancellation. Committed updates remain available.

```sh
lia -w ./case trace list
lia -w ./case trace export 1 > trace-1.jsonl
```

`traces.sqlite` records provider timings and token usage, stop reasons, compactions, skill reads, and tool results through the end of the run. The request immediately after a compaction identifies that compaction so it can be compared with ordinary requests. Redacted structured bodies have separate caps of 128 KiB per event and 2 MiB per run. Use the Pi session ID and tool operation IDs to match traces with the transcript. Historical traces from the former agent can also contain original HTTP or SSE captures. Trace export still reads version 1 and 2 events from existing cases.

## Extend log parsing and investigation skills

Place a user Skill at `skills/<name>/SKILL.md` under the dedicated Pi profile. A user Skill with the same name takes precedence over the bundled one. `lia init ./lia-config` exports editable copies. `lia --skill-dir ./lia-config chat` explicitly selects that Skill configuration instead of the profile's own Skills. Bundled skills cover discovery, parsing, investigation, classification, reporting, and interpretation of EvtxECmd exports. Add or change trusted Markdown Skills to adapt the workflow.

Skills can be up to 256 KiB. `lia_skill` returns bounded UTF-8 pages. Continue with `next_offset` and the returned `sha256` so all pages come from the same version. To customize the system prompt, add `prompts/SYSTEM.md` outside the case work directory. LIA checks the explicit `--skill-dir` first, then the dedicated profile, then the bundled prompt. The case tool restrictions continue to apply.

For unknown log formats, `--parser parser.json` accepts a declarative definition. For example:

```json
{
  "type": "regex",
  "pattern": "^(?P<time>[^ ]+) user=(?P<username>[^ ]+) (?P<action>.*)$",
  "timestamp_field": "time",
  "timestamp_format": "%+"
}
```

Other rule types are `delimited` (`delimiter` and `fields`), `key_value`, and `native` for adding timestamp rules to structured input. UTC normalization uses the record's explicit offset or a fixed `timestamp_offset` from an operator-supplied parser. Values without an offset remain available in their original form with an unknown UTC time. Pi can use operator-configured offsets. Import previews show the original timestamp and its normalization basis. A `record_start` regex can define multiline boundaries for plain text. Use `inspect --parser parser.json ./logs` or ask Pi to preview the settings on a bounded original sample before importing.

## Storage and trust

A case holds `logs.duckdb` and `investigation.sqlite` for the log catalog and investigation state. The Rust process holding the case lock owns both. Pi and the dashboard use its loopback API with distinct credentials. The dashboard reads committed state and supports log browsing while a separate worker verifies an original. Pi can request one case operation at a time. The dashboard remains available to show its progress and request cancellation.

Logs are opened for reading and are treated as investigation data. The case file tools reject traversal, symlinks, hard links and writes overlapping registered inputs. Report paths are relative to the selected export directory. Scope information follows the evidence IDs, including whether byte offsets refer to the original file or to a decompressed stream.

The methodology follows the investigation process described in [Vibe-Based Log Analysis](https://sumeshi.github.io/posts/works/vibe-based-log-analysis), including separating observations from hypotheses and preserving context and counterevidence.

## Storage and performance measurements

After the Pi migration, a Linux x86-64 release build scanned 1 GiB of synthetic text (131,072 records) and indexed the one record matching a literal filter. With DuckDB configured for two threads and 512 MB, the scan took 2.49 seconds, peaked at 50.8 MiB of RSS, and left a 4.82 MiB case. The recorded byte position and file SHA-256 identified the original match.

On the same Linux release build, a 10 GiB synthetic file of 1,310,720 fixed-width records with one repeated timestamp was indexed without a group accelerator in 30.3 seconds. Searching for the last record's literal took 6.50 seconds, ID lookup took 0.12 seconds, and SHA-256 verification of the cited original took 9.12 seconds. The case occupied 2.58 MiB and peak RSS across the run was 159 MiB. The repeated metadata compresses well and the timings describe this fixture.

In a separate Linux release test with the bundled Pi, grouping 100,000 synthetic JSONL records by one field produced 45 buckets. The first capture took 772 ms of Core time. For three equivalent continuation pages, the median was 1,202 ms with a live aggregate and 4 ms with captured ranks. The bucket keys, counts, and representative record IDs matched.

In a case with 120 synthetic entries each for findings, entities, relations, classifications, tasks, and activity, ordinary dashboard refresh responses dropped from approximately 5.22 MB to 3.6 kB. Relationship details and classification pages load when opened.

The following earlier measurements used precomputed normalized group keys and synthetic timestamped text logs on Linux x86-64 with a 4-vCPU quota and 32 GiB of RAM. DuckDB used 2 threads, a 512 MB buffer budget, and its bundled dev build. LIA, regex, regex-automata, and SHA-256 used dev builds with optimization level 3. Workspace sizes exclude the source files.

| Workload | Storage | Import | Peak process RSS | Workspace at exit |
| --- | --- | ---: | ---: | ---: |
| 256 MiB, 32,768 records | Previous full-text and parsed copies | 10.06 s | 1,049 MiB | 513.30 MiB |
| Same 256 MiB source | References | 2.67 s | 74 MiB | 1.55 MiB |
| 10 GiB, 1,310,720 records | References | 112.77 s | 178 MiB | 11.80 MiB |

A literal search for a record near the end of the 256 MiB source took 1.21 s with full copies and 2.65 s with references. Verifying that record against the original took 0.36 s and 0.38 s respectively. The 10 GiB source used 8 KiB records with repeated event shapes. Finding a literal match in the last record took 63.51 s. Looking it up by ID took 0.66 s, and verifying its bytes and original SHA-256 took 19.65 s. Workspace size depends on the number of records and the compressibility of index metadata.

Materializing a one-minute interval in the 256 MiB case added 15.50 MiB to the workspace for 1,920 selected records. Repeating the command added zero records. With the original moved away, the selected records retained their text and adjacent records stayed referenced.

With inventory-only scanning, 20,000 synthetic one-line files were registered in 1.13 s, using 2.01 MiB in the log database with zero indexed records. On a separate 100,000-record fixture with distinct normalized keys, the default index used 1.76 MiB and the opt-in group index used 5.01 MiB. These runs used the debug CLI.
