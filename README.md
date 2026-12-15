# LIA: Log Investigation Agent

This fork of [sumeshi/lia](https://github.com/sumeshi/lia) adds a deterministic claim review, source-clock validation and recovery from stalled searches. See [reviewing reports](#4-reviewing-reports) for the limits of the checks. The sample investigation below comes from upstream.

LIA is an AI agent that investigates log files and produces reports with citations to the original records. It can run entirely offline with a local LLM.

**[Sample investigation report](samples/REPORT.md)** — LIA investigated 62,031 Windows Security events in **19m 09s** using Qwen4-35B-A3B on an RTX 2070 SUPER (8 GB).

- **Automatic Mode:** Specify files or directories to start an autonomous investigation following the default investigation policy (`SYSTEM.md`). You can also provide additional investigation instructions.
- **Manual Mode:** Provide investigation instructions in natural language through an interactive UI. Review the results and request further investigation.

![Case overview showing event volume, four Findings, and recent investigation activity](samples/images/overview.png)

![LIA reviewing log records and summarizing findings in the terminal](samples/images/lia-investigation.gif)

## Investigation Features

- **Log discovery and indexing.** Examines the supplied logs and parses and indexes the portions needed for detailed investigation. Supports plain text, CSV, TSV, JSONL, JSON, and GZIP-compressed logs. Retains references to the original files and reads them as needed.
- **Record search and grouping.** Filters records by text, structured fields, classifications, and time. Groups related records to examine patterns and distributions.
- **Investigation state persistence.** Saves Findings, hypotheses, Assets, relationships, evidence-based classifications, unfinished tasks, and aggregation results that can be cited later. Previously collected information and evidence remain available when you resume an investigation.
- **Report export.** Produces Markdown reports and corresponding evidence JSON files. Reports can cite original records, Findings, and saved search and aggregation results.

## Quick Start

### 1. Installation

Build this fork from its checkout. On macOS or Linux with Rust, Python 3.10+, curl, tar, xz and zip installed, run `bash scripts/package-lia.sh`. On Windows use `scripts/package-lia-windows.ps1`. Extract the resulting ZIP, open a terminal in the extracted directory and keep the bundled `pi/` and `config/` directories alongside the executable. The [upstream releases](https://github.com/sumeshi/lia/releases/latest) predate these changes.

The package includes Pi Coding Agent and Node.js. You supply the model and inference server. With a local server, you can investigate logs offline. On Windows, use `.\lia.exe` in PowerShell wherever the examples show `./lia`.

### 2. Model Configuration

Add a provider configuration like the following to `config/models.json`, located alongside the executable.

```json
{
  "providers": {
    "polystrata": {
      "baseUrl": "http://127.0.0.1:8080/v1",
      "api": "openai-completions",
      "apiKey": "your-api-key",
      "models": [
        {
          "id": "YOUR_SERVED_MODEL_ID",
          "contextWindow": 65536
        }
      ]
    }
  }
}
```

Adjust the URL, model ID, and context window to match your environment.
For more configuration details, see [Pi Docs - Providers](https://docs.pi.dev/latest/providers).

### 3. Starting an Investigation

The examples below use `./logs` as the input directory and `./case` as the workspace LIA creates for the investigation. You can also specify individual log files instead of a directory.

#### Manual Mode

To investigate interactively, run:

```sh
./lia -w ./case chat ./logs
```

In the TUI, check that the correct model is selected, then enter an investigation prompt such as:

```text
Investigate these logs and save a Markdown report. Summarize what happened, cite the supporting records, and explain any gaps or unresolved questions.
```

![Starting LIA in Manual Mode from Windows PowerShell](samples/images/lia-quickstart.gif)

If you already know something about the incident, provide that information first. For example: "I have found signs of a brute-force attack. Were any accounts successfully logged into?"

If you know the relevant time range, hosts, or accounts, providing that information can help narrow the scope of the investigation.

#### Automatic Mode

To start an automatic investigation, run the following command.

```sh
./lia -w ./case investigate ./logs
```

Use `--prompt` to provide specific investigation instructions.

```sh
./lia -w ./case investigate ./logs --prompt "Investigate these logs and save a Markdown report with evidence citations and any gaps in coverage."
```

If an external runner limits the investigation time, set `LIA_INVESTIGATION_BUDGET_SECONDS` to the time available for each automatic invocation. For example, `LIA_INVESTIGATION_BUDGET_SECONDS=300 ./lia -w ./case investigate ./logs` gives the agent a five-minute planning budget on macOS and Linux. LIA signals when to reserve time for review and publication. The runner still enforces the deadline. Repeated failures or identical results can pause an unproductive tool and eventually stop the investigation. Check whether a final report exists before relying on a run. Drafts can contain incomplete or incorrect conclusions.

#### Recovery and controlled comparisons

On this branch, `LIA_FEATURES` selects which changes run. Set it before starting LIA. Omit it for all nine changes, use `none` for the earlier behavior, or specify one or more names separated by commas. Unknown names cause a startup error. Each investigation should use a fresh case when comparing settings.

```sh
LIA_FEATURES=none ./lia -w ./control investigate ./logs
LIA_FEATURES=finish ./lia -w ./format-only investigate ./logs
LIA_FEATURES=partial,state ./lia -w ./recovery investigate ./logs
```

| Switch | What it does | What to verify |
| --- | --- | --- |
| `partial` | Records automatic run status at startup and saves an unverified Markdown snapshot after a draft write or review. | Check the revision hash and capture time. Snapshots can survive a later publication. A start record alone contains no investigation findings. |
| `gate` | Distinguishes a direct conflict with an original, source clock or exact saved zero claim from an ambiguous field path, attribution or possible coverage gap. | Match the entity and interval before relying on a negative inference. Review completeness, citation, timestamp and revision checks still apply. |
| `finish` | Repairs unambiguous JSON fences in automatic investigations and supplies the reviewed hash and eligible missing title for an explicit finalization request. | Only Core can publish. It checks the revision again. JSON syntax does not establish answer correctness. |
| `state` | Retains first and latest nonempty JSON and cited observations independently of later draft edits. | Ask the agent to read `lia_case_state` with `answers_for` set to the draft path. Check each source hash, field and citation before reuse. |
| `clock` | Makes `lia_clock` available on clock arithmetic requests. Name it in the prompt to request it directly. | Verify the event, matching calibration and independence of errors. Offsets are local minus UTC. Each radius is inclusive, in whole seconds. Local timestamp precision can reach milliseconds. |
| `bounds` | Stops automatic verification or repair after four stalled rounds of that kind. | Read the outstanding issues and any pending operation before resuming. Other loop and deadline limits still apply. |

Only count entries in the report collection as published. A timeout before a successful Markdown write can leave only a status record. A failed checkpoint write produces a diagnostic and does not undo an acknowledged edit. Keep recovery files private along with the rest of the case.

### Comparing evidence checks

The default includes three more switches. To reproduce the preceding branch’s selection, set `LIA_FEATURES=partial,gate,finish,state,clock,bounds`. Append one of `timestamps`, `checks` or `assembly` to isolate its effect. Use separate case folders and the same inputs.

**Timestamp integrity** (`timestamps`). Preview a parser and check `timestamp_validation` before importing. An import that loses usable UTC or local timestamps relative to native parsing or a comparable active index can fail with `timestamp_coverage_loss`. The transaction rolls back. If a parser and filter change together, LIA can conservatively reject an intentional narrowing. Apply the parser change first, then the filter. Check the parser field name, format, time zone and filters, then verify `timestamp_coverage` on the successful index. Missing timestamps mean that neither file order nor an empty time filter can establish what happened.

An operator who intentionally accepts reduced coverage for one inventory item can start that investigation with `LIA_ALLOW_TIMESTAMP_LOSS=42`, replacing 42 with the actual inventory ID. The choice applies to that process and item only. It leaves timestamp format conflict checks active. The model cannot set it through the import options.

**Verification failures** (`checks`). Follow `failure_class` and `check_repair` on a failed review. A mismatch requires reconciling the compared values. For a missing field or parse failure, inspect the original and correct the extraction first. A unique, exact quote from eligible unstructured evidence can be acknowledged using the supplied review arguments. Read any omitted context before accepting. The acknowledgement verifies text only. The selected field remains unverified and the receipt carries a scope warning. Changed originals require review again.

**Answer assembly** (`assembly`). When the operator requests a named JSON object, Pi can offer an optional `answer_fields` list on `lia_work_write`. Supply the exact requested key and one source per entry. The agent can select an original field, a complete saved count, or an explicitly cited judgment. Supply any prose separately in `content`. Use `answer_decode_json` for encoded paths. Pi supplies the operator’s tag and generates the internal directive for Core. A normal handwritten report remains available. Explicit English requests for arrays use the handwritten path. Objects and lists shaped exactly like internal binding plans are reserved and may be rejected as misplaced instructions.

For a direct Core draft, put one top-level `lia-answers` fenced block in the Markdown draft. Substitute the requested tag, output keys and actual evidence, query and finding IDs. For example, an investigator with a verified status on E3 linked to F1 and a complete saved count Q2 can write the following draft.

````markdown
# Import audit

```lia-answers
{
  "tag": "result",
  "fields": {
    "status": {"evidence_id": 3, "field": "status", "finding_id": 1},
    "record_count": {"query_id": 2},
    "assessment": {"judgment": "undetermined", "evidence": [3]}
  }
}
```
````

Core reads the original, replays the saved count, and renders cited values and the requested JSON before review. It repeats the checks at publication. A finding link is optional. Use `decode_json` at the top level for encoded fields. Select up to eight fields with at least one verified scalar or count. The investigator remains responsible for the selector’s meaning and any judgment. Check `rendered_changes.answer_assembly` before making a separate publication request. The evidence sidecar retains the origin of each field. Avoid a second copy of the output JSON in the draft.

### 4. Reviewing Reports

Generated reports are saved to `./case/reports/`.

The Markdown file is the main report for reading. The accompanying `.evidence.json` records the cited evidence, verification status, saved aggregation results, and field comparisons performed.

Reports use the following citation formats:

| Reference | Content |
| --- | --- |
| `[E42]` | A log record |
| `[F2]` | A saved Finding |
| `[Q3]` | A saved search or aggregation result |

If you have questions about a statement in the report, follow these citations to review the supporting information.

#### Checking an individual claim

Open **Reports**, select a report and expand **Claim review**. Filter by status and select a line number to find the corresponding statement. Open its record, finding or saved query to inspect the evidence. The companion JSON stores the same review under `claim_ledger`. Older reports retain their original evidence details.

| Status | What to do |
| --- | --- |
| Supported | Inspect the predicate that matched. A field match alone cannot establish causation or intent. |
| Contradicted | Compare the assertion with the record values and chronology. Correct or withdraw a conflicting statement. |
| Unresolved | Check source coverage, missing identifiers, clock basis and possible alternative explanations. |
| Not assessed | Review the statement manually. The deterministic checks have limited coverage. |

The reviewer runs independently of the investigator's confidence labels. It checks a bounded set of visible statements and cited data. It can miss uncited counterexamples, complex wording or omissions. Check the omitted count when reviewing long reports. A matched claim does not certify the surrounding narrative.

The checks use English cues. They consider up to 256 statements within a 128 KiB ledger, up to 12 links per statement and up to 192 verified records from a 2 MiB sample. A matching scalar in a sentence is only a field-level observation. The remaining assertion may still require review. A missing check never proves a negative.

If you explicitly request a named JSON fence, Pi can change the generic `json` tag on a single valid object or array in a new Markdown draft. It preserves the JSON bytes and records the change in the tool trace. Other formatting issues are advisory. Check the response against your own schema before automating decisions.

For precise checks, state one fact per sentence, put its citation beside it and use the original field names. For example, write `result=denied [E8]` for a recorded denial. A report of zero matches should specify the examined source, filter, time interval and gaps. A shared identifier can have a different meaning in a different tenant, domain or host.

For decimal timestamps, compare the original values with the preview before indexing. In a custom Chrono format, `%.f` consumes the decimal point and its fractional digits. A literal dot followed by `%f` reads an integer count of nanoseconds and can change the order of events. Check clock offsets separately. The improved parser applies during import. Reindex earlier sources in a fresh case to compare timelines without changing historical evidence.

### 5. Resuming a Case (Optional)

Run the following command to resume the most recent conversation in the same workspace.

```sh
./lia -w ./case chat
```

Use Pi's `/resume` command to select another conversation within the case. Previously saved Findings, tasks, aggregation results, and drafts remain available after resuming.

### 6. Opening the Case Dashboard (Optional)

```sh
./lia -w ./case view
```

Open the displayed URL in your browser. The dashboard works without an LLM.

**Events** · Select a time range to narrow the record list.

![Hourly event counts and timestamped records from Security.csv](samples/images/events.png)

**Assets** · Select a node to see which records connect it to other identifiers. A shared record establishes co-occurrence only.

![An asset graph with the selected domain's connections and evidence IDs](samples/images/assets.png)

**Reports** · Check which records and fields LIA verified, then follow citations back to the evidence.

![Executive summary with links to the cited log records](samples/images/report.png)

**Report timeline** · Compare the sequence of events with the records cited in each row.

![A report timeline showing source-local times and clickable evidence references](samples/images/timeline.png)

## Architecture

The model chooses which logs to examine, tests explanations, and writes the report. Pi Coding Agent runs the conversation, calls the model and tools, and manages context. LIA Core indexes and searches logs, tracks original evidence, stores investigation state, and checks report citations and source integrity. Skills provide investigation guidance and the standard report structure.

```mermaid
---
config:
  theme: base
  themeVariables:
    primaryColor: "#ffffff"
    primaryTextColor: "#242424"
    primaryBorderColor: "#888888"
    lineColor: "#777777"
    fontFamily: "Arial"
  flowchart:
    curve: linear
    nodeSpacing: 24
    rankSpacing: 36
---
flowchart TD
    User["User"] <-->|Request / Response| Pi
    LLM["LLM"] <-->|Reasoning| Pi

    subgraph LIA["LIA"]
        Pi["Pi Coding Agent"]
        Pi <-->|Tool Calls / Results| Core

        subgraph Core["LIA Core"]
            direction TB
            A["Log Discovery & Indexing"]
            B["Search & Aggregation"]
            C["State Management"]
            D["Report Publication"]
        end
    end

    Core -->|Reads| Logs["Logs"]
    Core -->|Publishes| Reports["Report"]
```

## Case Directory and Traces

| Path | Content |
| --- | --- |
| `logs.duckdb` | Source inventory, indexed records, and references to original files |
| `investigation.sqlite` | Findings, Assets, Relations, classifications, tasks, saved aggregation results, and operation history |
| `pi-sessions/` | Conversations, prompts, tool calls and results, and Skill loading history |
| `traces.sqlite` | Provider processing times, token usage, stop reasons, compaction, and tool diagnostics |
| `work/` | Working files and report drafts |
| `partials/` | Run status and unverified Markdown snapshots |
| `answers/` | Unverified structured answers and observations with revision hashes |
| `reports/` | Markdown reports and evidence JSON files |

The case directory stores references to the original logs rather than the original log files themselves. Keep the original log files if you need to verify the investigation results later.

If the model stops or execution fails, check the conversation history and provider traces.

```sh
./lia -w ./case trace list
./lia -w ./case trace export 1 > trace-1.jsonl
```

## Customizing LIA

### Profiles

LIA uses a dedicated Pi profile. By default, it uses the `config/` directory alongside the executable.

To use a different profile, set `LIA_PI_PROFILE` to an absolute path.

Manage provider access and model selection through Pi's `/login` and `/model` commands. Use the `LIA_PI_KEY_` prefix for model API key environment variables passed through LIA.

### Prompts

LIA's default investigation policy is defined in `prompts/SYSTEM.md`.

Run the following command to export editable copies of the system prompt and bundled Skills.

```sh
./lia init ./lia-config
```

Edit the exported `prompts/SYSTEM.md` to change the investigation policy, evidence handling, and report preparation guidelines.

Place the edited configuration in the dedicated profile or specify it explicitly with `--skill-dir`.

```sh
./lia -w ./case --skill-dir ./lia-config chat ./logs
```

### Skills

Skills are Markdown files that provide the LLM with log investigation methods and knowledge of specific log formats. LIA includes the following Skills.

| Skill | Description |
| --- | --- |
| `log-discovery` | Discovering logs and defining the investigation scope |
| `log-parsing` | Understanding log structures, extracting fields, and handling timestamps |
| `log-investigation` | Forming and testing hypotheses and investigating related records |
| `log-classification` | Classifying records and verifying the scope of each classification |
| `reporting` | Writing and reviewing reports with evidence citations |

The LLM consults the Skills it needs for the investigation.

To add your own investigation methods or knowledge of specific log formats, create `skills/<skill-name>/SKILL.md`. You can also edit existing Skills.

```text
lia-config/
├── prompts/
│   └── SYSTEM.md
└── skills/
    ├── log-investigation/
    │   └── SKILL.md
    └── custom-skill/
        └── SKILL.md
```

For details on writing Skills, see [Pi Docs - Skills](https://docs.pi.dev/latest/skills).

### Parsers

LIA supports native, regex, delimited, and key-value parser configurations.

For logs that require custom parsing, create a `parser.json` file such as:

```json
{
  "type": "regex",
  "pattern": "^(?P<time>[^ ]+) user=(?P<username>[^ ]+) (?P<action>.*)$",
  "timestamp_field": "time",
  "timestamp_format": "%+"
}
```

Specify the log file the parser applies to. In Manual Mode, paste the configuration into the conversation. In Automatic Mode, include it in the investigation prompt.

```sh
./lia -w ./case investigate ./logs --prompt "Preview this parser for ./logs/access.log. If the preview is valid, use the same parser when indexing that file. Investigate the logs and save a report.

$(cat ./parser.json)"
```

To supply a known source clock, tell Pi which file it applies to and give the fixed offset. For example, say “The `access.log` clock is UTC+09:00.” Pi uses the quoted operator statement when applying `timestamp_offset` in the parser configuration. LIA records the offset and its origin with the indexed source. Embedded offsets in the logs take precedence. Without an established offset, LIA preserves the original timestamp text and any parsed local time.

## Tested Environment

On the [test system described in the sample report](samples/REPORT.md), Qwen4-35B-A3B typically generated **50–100 tok/s**. Investigating all 62,031 records took **about 20–60 minutes**, depending on the model’s thinking level.

LIA is designed to run locally on hardware costing **$1,000 or less**. We do not plan to require larger language models than this budget allows.

The rest is up to humanity’s technological progress.

## Notice

LIA is still under development.

Although it is designed to minimize errors, it may produce incorrect answers or insufficiently supported findings depending on the LLM and the logs provided.

Do not take the output at face value. Use it appropriately by checking supporting evidence in the original logs and treating the results as input to your investigation decisions.

**Treat the case directory and exports as sensitive.** Indexed data, Pi sessions, traces, reports, and evidence JSON can contain log excerpts, local paths, identifiers, prompts, and model responses. Restrict access and review copies before sharing them. If you use a remote model, investigation data may also be sent to that provider.

## References

LIA uses [Pi Coding Agent](https://pi.dev/). We are deeply grateful to its developers.

## Licenses

[MIT License](LICENSE)
