# LIA · Log Investigation Agent

LIA is a local workspace for **investigating logs and writing reports you can verify against the original records**. Give it the files or directories for a case and ask a question in plain English. The bundled Pi Coding Agent can inspect unfamiliar inputs, choose which files to index, follow up on search results, and save a report with citations. You can watch the investigation in the local dashboard or work through the same evidence yourself with the CLI.

Use LIA to reconstruct a timeline, trace activity across log sources, or check whether the available records support a suspected incident. For example, if a series of failed sign-ins is followed by a successful one, you can group the failures, inspect the surrounding events, and save what the logs establish alongside the questions that remain. LIA keeps the evidence, search scope, findings, and unfinished work in the case, so you can reopen it and review how the report was built.

The Rust Core owns the case and handles parsing, indexing, search, and evidence verification. Pi uses those tools to investigate with a model you configure, such as Qwen4 served by PolyStrata. The dashboard and CLI can browse and verify evidence without a model.

[Quick start](#quick-start) · [PolyStrata setup](#connect-pi-to-polystrata) · [Manual investigation](#investigate-without-a-model) · [Report format](#incident-report-format) · [Case files and recovery](#case-files-and-recovery)

## What LIA does

- **Discover and index selectively.** Register files first, preview how they parse, and index the sources or ranges relevant to the case. LIA supports plain text, CSV, TSV, JSONL, JSON, and GZIP-compressed input. The index references original files and reads log text on demand.
- **Search, group, and inspect records.** Filter by text, typed fields, classification, or time. Group related records to see distributions and open the matching records from the dashboard. Where a source has no confirmed UTC offset, you can still use its recorded local time. Searches and aggregates report their scope and omissions.
- **Keep the investigation in the case.** Save findings and hypotheses, evidence-backed classifications, open tasks, and measurements you can cite again. When you revisit a finding, its evidence and review history are available alongside the current text.
- **Review and export a report.** Publish Markdown with a companion evidence JSON file. A report can cite an original record, a finding, or a saved measurement. LIA verifies references and requested field comparisons. The investigator assesses whether the evidence supports the conclusions.

## Quick start

### 1. Install or build

| Platform | How to get LIA |
| --- | --- |
| Windows x64 | Open a successful workflow run and download the Windows ZIP under **Artifacts**. [Windows x64 ZIP workflow](https://github.com/sumeshi/lia/actions/workflows/windows-x64.yml) |
| Linux or macOS | From the checkout, run `bash scripts/package-lia.sh`. The x64 or arm64 ZIP is written to `target/`. [Build requirements](#build-and-test-from-source) |

Extract the whole ZIP and run the executable from the extracted directory. The package includes Pi and Node.js. On Windows, use `.\lia.exe` in PowerShell where the examples use `./lia`.

### 2. Start an investigation

The examples use `./logs` as the input directory and `./case` as the workspace LIA creates. You can also pass individual log files. Keep the original inputs available so LIA can verify their contents when you follow a citation.

[Configure a model](#connect-pi-to-polystrata), then start the bundled terminal agent.

```sh
./lia -w ./case chat ./logs
```

Choose a model with `/model` in Pi. LIA registers the supplied inputs and prints the local dashboard link. Open that link to follow the case, then paste the following prompt into Pi.

```text
Investigate these logs and save a Markdown report. Summarize what happened,
cite the supporting records, and explain any gaps or unresolved questions.
```

If you already have a question, put it up front. For example, ask “Did any account sign in successfully after repeated failures?” You can add a time range, source, or host if you know it. Ask Pi which sources and dates support its answer when the scope matters.

### 3. Review the findings and report

Use **Files** to see which inputs were found and indexed, and **Timeline** or **Groups** to inspect the matching records. In **Reports**, open the report and follow its citations. For example, `[E42]` identifies an original log record, `[F2]` a saved finding, and `[Q3]` a saved search or aggregate with its scope. Check that original records support the narrative and that reported counts cover the stated sources and dates.

Published reports are saved under `./case/reports/` by default. The Markdown is the report you read. Its companion `.evidence.json` records verification status, saved measurements, and any targeted field checks. After leaving Pi, you can list and export reports from the CLI. Substitute the ID from the list for `1`.

```sh
./lia -w ./case reports
./lia -w ./case export-report 1
./lia -w ./case export-report 1 --evidence
```

### 4. Resume the case or run one prompt

Run `./lia -w ./case chat` to reopen the most recent conversation for the same workspace. Use `/resume` in Pi to select another conversation in that case. Previously saved findings, tasks, measurements, and drafts are available when you return.

For a single run, save your default model with `Ctrl+S` in Pi's `/model` picker, then run:

```sh
./lia -w ./case investigate ./logs --prompt "Investigate these logs and save a Markdown report with evidence citations and any gaps in coverage."
```

`investigate` runs one prompt and checks whether a new report was saved. Add `--web` to use the dashboard while the investigation runs. If the run stops early, its committed findings, tasks, and drafts stay in the case.

## Connect Pi to PolyStrata

Start PolyStrata and load your model. Add this provider to `config/models.json` beside the packaged executable. For a source build or custom profile, use the profile directory printed by LIA. [PolyStrata](https://github.com/simplexai-labs/PolyStrata)

```json
{
  "providers": {
    "polystrata": {
      "baseUrl": "http://127.0.0.1:8080/v1",
      "api": "openai-completions",
      "apiKey": "local",
      "models": [{ "id": "YOUR_SERVED_MODEL_ID", "contextWindow": 65536 }]
    }
  }
}
```

Set the URL, model ID, and context window to match your deployment. The example uses PolyStrata's default loopback address and a placeholder key for a local server that accepts it. For an authenticated server, set `apiKey` to `"$LIA_PI_KEY_POLYSTRATA"` and supply that environment variable before starting LIA. Model-assisted runs send the investigation context and requested log excerpts to the configured endpoint.

### Reference model setup

This is the maintainer's local setup.

| Component | Configuration |
| --- | --- |
| Inference server | PolyStrata |
| Model | Qwen4-35B-A3B, UD-IQ4_XS |
| Agent and context | Pi Coding Agent, 64K tokens |
| CPU | Intel Core i7-8700 |
| GPU | NVIDIA GeForce RTX 2070 SUPER, 8 GB VRAM |
| RAM | 40 GB DDR4 |
| OS | Arch Linux |

## Investigate without a model

The CLI and dashboard work without model credentials. Start by registering the inputs and inspecting the inventory.

```sh
./lia -w ./case scan ./logs
./lia -w ./case inventory
```

Use `inspect-source` to preview a registered input by its inventory ID or `index-source` to index it. For a small collection, you can index the directory and run a case-insensitive literal search directly.

```sh
./lia -w ./case scan ./logs --index
./lia -w ./case query --text "authentication failed"
```

Take a record ID from the query result and pass its numeric part to `read`. For example, the following verifies the original for `[E42]` and requests two nearby indexed records on each side.

```sh
./lia -w ./case read 42 --context 2
./lia -w ./case view
```

Open the localhost link printed by `view`. In **Files**, you can see inventory entries, import scopes, and earlier source revisions. **Timeline** uses UTC by default. Select one source to inspect its local clock, or use record order to include records without a usable timestamp. **Groups** lets you open a group and inspect its matching records in **Timeline**. A standalone dashboard holds the case open. Use **Stop server** before running commands that need to open the case databases.

### Narrow the scope and check what was searched

- Use `scan --index --contains "authentication"` to index records matching a literal filter. Use `index-source` when you only need one input, or `import` to explicitly index paths. A scan interrupted during indexing can be run again to continue from committed files.
- Add `query --source ID` to search one indexed source. Use RFC3339 timestamps with offsets for `--from` and `--to`. For a single source without a confirmed UTC offset, use `--local-timeline` with offset-free `--local-from` and `--local-to`. Time starts are inclusive and ends are exclusive.
- Use `group --field FIELD` to see a distribution or `sources --source ID --timeline` for time minima, maxima, ordering reversals, and unknown timestamps. Time bounds can differ from the first and last records in file order.
- Check `complete`, `omitted`, and the scope information in search output before drawing a conclusion from zero matches. Unindexed, filtered, unparsed, and unavailable records can limit what a search establishes.
- Use `read` to verify excerpts against originals. LIA can reuse evidence IDs for verified unchanged records and retains historical IDs when a replacement creates a new source revision. LIA reports when it can no longer verify an original.

## Incident report format

LIA writes investigation reports in plain English by default and follows an explicit request for another language. The reporting Skill leads with a short **5W1H summary** that states the conclusion, key evidence, and material limits. It uses short sentences and leaves detailed evidence to the body.

| Question | What to report |
| --- | --- |
| What | The activity investigated and the outcome the evidence supports |
| When | First and last observed times and their clock basis, with detection or response times when known |
| Where | Where the activity was observed and which systems, services, or data were affected |
| Who | Observed accounts, processes, or other actors, with attribution only when supported |
| Why | Established causes or contributing factors, with hypotheses and unknowns marked |
| How | The supported sequence or mechanism, including gaps between events |

Use **Scope and coverage**, a cited **Timeline**, **Findings and assessment**, **Impact and response**, or **Open questions** where they add information. A short report can cover the checked sources, result, and limits in a few bullets. State the searched scope before reporting zero matches and identify any source gaps that limit the conclusion.

The outline draws on the impact, timeline, and follow-up sections in public incident templates and the event attributes used in application logging. [PagerDuty postmortem template](https://github.com/PagerDuty/incident-response-docs/blob/master/docs/after/post_mortem_template.md) · [GitLab production incident template](https://gitlab.com/gitlab-com/gl-infra/production/-/blob/master/.gitlab/issue_templates/incident.md) · [OWASP logging guidance](https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/Logging_Cheat_Sheet.md#event-attributes)

### Review evidence and draft claims

- **Inspect structured fields.** Ask Pi to show the source schema and request only the fields it needs. In Pi's query and read tools, use top-level field names or JSON Pointers for nested fields. Specify `decode_json` when a field contains encoded JSON.
- **Preserve counts and search scope.** Pi's count and group tools save bounded measurements by default. It can save a query page explicitly, then reopen the saved result and cite it with a `[Q#]` reference. Check the selector, covered time range, excluded records, and captured page before reporting a total.
- **Keep findings and hypotheses up to date.** Ask Pi to record what the logs show, distinguish uncertain explanations, and save concrete next steps. Use `findings`, `review-finding`, or `todo list --status open` from the CLI to inspect or review saved work. Preview the affected records before applying a broad classification.
- **Review the current draft.** Pi saves the draft under `work/` and can compare selected fields with expected values during report review. After a change to the draft or a cited finding, review the updated version before publication. The receipt preserves which field checks ran and what the cited findings said at publication.
- **Correct the draft in place.** Pi can read its physical lines and replace several ranges in one revision. Citation review lists suspect references and points to their editable draft positions. Pi can fix confirmed citations in a batch by choosing the exact existing references. Expanded measurement content is marked separately.

## Case files and recovery

| Path | Contents |
| --- | --- |
| `logs.duckdb` | Source inventory, indexed records, and original file references |
| `investigation.sqlite` | Findings, classifications, tasks, saved measurements, and operation history |
| `pi-sessions/` | Conversation, prompts, tool calls and results, and Skill reads |
| `traces.sqlite` | Provider timing, token usage, stop reasons, compactions, and tool diagnostics |
| `work/` and `reports/` | Working files and drafts, published Markdown, and evidence receipts |

The case normally stores references to the original log files. Retain those files when archiving a case you want to verify later. To cache a selected UTC time window for repeated reading, use `materialize`. Use `unmaterialize` to release it after verifying the original.

If you interrupt Pi with Escape or cancel a dashboard operation, committed updates remain in the case. Use `activity` to check an operation's recorded outcome before retrying it. If the model stops or the run fails, compare its conversation with the provider trace.

```sh
./lia -w ./case trace list
./lia -w ./case trace export 1 > trace-1.jsonl
```

## Customize parsers and Skills

LIA uses the dedicated Pi profile shown on startup. A packaged build defaults to its adjacent `config/` directory. Set `LIA_PI_PROFILE` to an absolute path to choose another profile. Pi's `/login` and `/model` manage provider access and model selection. The model-key variables passed through by LIA use the `LIA_PI_KEY_` prefix.

For logs that need custom parsing, pass `--parser parser.json` to `inspect` to check a sample, then reuse the parser when indexing. LIA supports native, regex, delimited, and key-value configurations. A time without an explicit or configured offset retains its original text and local time when parseable.

```json
{
  "type": "regex",
  "pattern": "^(?P<time>[^ ]+) user=(?P<username>[^ ]+) (?P<action>.*)$",
  "timestamp_field": "time",
  "timestamp_format": "%+"
}
```

Run `./lia init ./lia-config` to export editable copies of the system prompt and bundled Markdown Skills. Put trusted overrides in the dedicated profile or use `--skill-dir ./lia-config` explicitly. Bundled Skills cover log discovery, parsing, investigation, classification, reporting, and EvtxECmd exports.

## Build and test from source

Install Rust 1.88 or newer and a C++ toolchain. Run `bash scripts/package-lia.sh --prepare` to prepare the pinned Pi runtime for the checkout, or `bash scripts/package-lia.sh` to build the full Linux or macOS ZIP. Run `cargo test --locked` for the Rust suite, including offline workflows. For an evaluation against known evidence and verdicts, use the repository's synthetic investigation cases. [Synthetic evaluation instructions](https://github.com/sumeshi/lia/blob/main/scripts/eval-investigations.md)

[MIT license](LICENSE)
