# LIA: Log Investigation Agent

LIA is an **AI harness for investigating text-based logs and producing reports that can be verified against the original records**. With Skills tailored to log investigation and a graph structure that preserves investigation state, LIA combines statistical methods with reasoning to investigate even large, unfamiliar log files.

LIA offers two modes: Automatic for initial triage and Manual for assisting investigators.

- **Automatic Mode:** Specify files or directories to start an autonomous investigation following the default investigation policy (`SYSTEM.md`). You can also provide additional investigation instructions.
- **Manual Mode:** Provide investigation instructions in natural language through an interactive UI. Review the results and request further investigation.

![Case overview showing event volume, four Findings, and recent investigation activity](samples/images/overview.png)

See the [sample report](samples/REPORT.md) from this investigation. It includes the prompt given to Qwen4, the model's conclusions, and a review against the original records.

## Investigation Features

- **Log discovery and indexing.** Examines the supplied logs and parses and indexes the portions needed for detailed investigation. Supports plain text, CSV, TSV, JSONL, JSON, and GZIP-compressed logs. Retains references to the original files and reads them as needed.
- **Record search and grouping.** Filters records by text, structured fields, classifications, and time. Groups related records to examine patterns and distributions.
- **Investigation state persistence.** Saves Findings, hypotheses, Assets, relationships, evidence-based classifications, unfinished tasks, and aggregation results that can be cited later. Previously collected information and evidence remain available when you resume an investigation.
- **Report export.** Produces Markdown reports and corresponding evidence JSON files. Reports can cite original records, Findings, and saved search and aggregation results.

## Quick Start

### 1. Installation

From the [latest release](https://github.com/sumeshi/lia/releases/latest), download the ZIP ending in `-windows-x64.zip` or `-linux-x64.zip`. Extract the entire ZIP and open a terminal in the extracted directory. Keep the bundled `pi/` and `config/` directories alongside the executable.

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

If you already know something about the incident, provide that information first. For example: "I have found signs of a brute-force attack. Were any accounts successfully logged into?"

If you know the relevant time range, hosts, or accounts, providing that information can help narrow the scope of the investigation.

#### Automatic Mode

To let the AI investigate while you go out and have some fun, run:

```sh
./lia -w ./case investigate ./logs
```

Use `--prompt` to provide specific investigation instructions.

```sh
./lia -w ./case investigate ./logs --prompt "Investigate these logs and save a Markdown report with evidence citations and any gaps in coverage."
```

### 4. Reviewing Reports

Generated reports are saved to `./case/reports/`.

The reporting Skill uses a structured incident investigation report by default, including for preliminary or inconclusive cases. Ask for a shorter report when you need one.

The Markdown file is the main report for reading. The accompanying `.evidence.json` records the cited evidence, verification status, saved aggregation results, and field comparisons performed.

Reports use the following citation formats:

| Reference | Content |
| --- | --- |
| `[E42]` | A log record |
| `[F2]` | A saved Finding |
| `[Q3]` | A saved search or aggregation result |

If you have questions about a statement in the report, follow these citations to review the supporting information.

### 5. Resuming a Case (Optional)

Run the following command to resume the most recent conversation in the same workspace.

```sh
./lia -w ./case chat
```

Use Pi's `/resume` command to select another conversation within the case. Previously saved Findings, tasks, aggregation results, and drafts remain available after resuming.

### 6. Opening the Case Dashboard (Optional)

The dashboard lets you review Assets discovered during the investigation, such as hosts, IP addresses, and domains, along with findings, hypotheses, and their relationships.

```sh
./lia -w ./case view
```

Open the displayed URL in your browser.

The dashboard shows the files under investigation, the timeline, grouping results, Findings, and reports. An LLM is not required to use the dashboard.

<details>
<summary>Explore the dashboard in four screenshots</summary>

**Events** · Select a time range to narrow the record list.

![Events filtered to one hour with a per-minute histogram and matching records](samples/images/events.png)

**Assets** · Select a node to see which records connect it to other identifiers. A shared record establishes co-occurrence only.

![An asset graph with the selected domain's connections and evidence IDs](samples/images/assets.png)

**Reports** · Check which records and fields LIA verified, then follow citations back to the evidence.

![Report summary with the verification scope and links to the supporting records](samples/images/report.png)

**Report timeline** · Compare the sequence of events with the records cited in each row.

![A report timeline showing source-local times and clickable evidence references](samples/images/timeline.png)

</details>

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
    Logs["Logs"] -->|Read| Core

    subgraph LIA["LIA"]
        Pi["Pi Coding Agent"]
        Pi <-->|Tool Calls / Results| Core

        subgraph Core["LIA Core"]
            direction TB
            A["Log Discovery & Indexing"]
            B["Search & Aggregation"]
            C["Investigation State Management"]
            D["Report Publication & Evidence Verification"]
        end
    end

    Core --> Reports["Markdown Report"]
```

## Case Directory and Traces

| Path | Content |
| --- | --- |
| `logs.duckdb` | Source inventory, indexed records, and references to original files |
| `investigation.sqlite` | Findings, Assets, Relations, classifications, tasks, saved aggregation results, and operation history |
| `pi-sessions/` | Conversations, prompts, tool calls and results, and Skill loading history |
| `traces.sqlite` | Provider processing times, token usage, stop reasons, compaction, and tool diagnostics |
| `work/` | Working files and report drafts |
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

Give Pi the parser JSON and name the log file it applies to. Pi passes the configuration as `options.parser` to `lia_preview_import` and reuses it in `lia_index_source` after a successful preview. In Manual Mode, paste the configuration into the conversation. In Automatic Mode, include it in the investigation prompt.

```sh
./lia -w ./case investigate ./logs --prompt "Preview this parser for ./logs/access.log. If the preview is valid, use the same parser when indexing that file. Investigate the logs and save a report.

$(cat ./parser.json)"
```

To supply a known source clock, tell Pi which file it applies to and give the fixed offset. For example, say “The `access.log` clock is UTC+09:00.” Pi uses the quoted operator statement when applying `timestamp_offset` in the parser configuration. LIA records the offset and its origin with the indexed source. Embedded offsets in the logs take precedence. Without an established offset, LIA preserves the original timestamp text and any parsed local time.

## Tested Environment

The maintainer has tested LIA in the following environment.

LIA is designed to support investigations with limited computing resources and budgets, using hardware configurations costing roughly USD 1,000 or less. As a rule, we will not make design changes that assume the use of larger models.

Stay tuned for humanity's future technological advances.

| Component | Configuration |
| --- | --- |
| CPU | Intel Core i7-8700 |
| GPU | NVIDIA GeForce RTX 2070 SUPER, 8 GB VRAM |
| RAM | 40 GB DDR4 |
| OS | Arch Linux |
| Inference server | PolyStrata |
| Model | Qwen4-35B-A3B, UD-IQ4_XS |
| Context window | 65,536 tokens |

## Notice

LIA is still under development.

Although it is designed to minimize errors, it may produce incorrect answers or insufficiently supported findings depending on the LLM and the logs provided.

Do not take the output at face value. Use it appropriately by checking supporting evidence in the original logs and treating the results as input to your investigation decisions.

**Treat the case directory and exports as sensitive.** Indexed data, Pi sessions, traces, reports, and evidence JSON can contain log excerpts, local paths, identifiers, prompts, and model responses. Restrict access and review copies before sharing them. If you use a remote model, investigation data may also be sent to that provider.

## References

LIA uses [Pi Coding Agent](https://pi.dev/). We are deeply grateful to its developers.

## Licenses

[MIT License](LICENSE)
