---
name: reporting
description: Write a cited Markdown incident or investigation report with a 5W1H summary. Save, review, and publish from the case work area.
---

# Write the report

## Incident report format

Use the operator's requested language throughout. Start with a descriptive title and a brief **Summary** of the current conclusion, principal evidence, and material uncertainty. Use 5W1H to decide what the reader needs. Combine related answers and state material unknowns or collection limits.

- **What** happened or was investigated, and what outcome did the available evidence establish?
- **When** was the activity first and last observed, and what clock or time zone applies? Distinguish event, detection, and response times when known.
- **Where** was the activity observed, and which systems, services, locations, or data were affected?
- **Who** or what was observed? Identify the recorded accounts, processes, or other actors and their roles. Establish attribution only when supported independently.
- **Why** did it happen? Give an established cause or contributing factors, or state that the cause is unknown. Label any proposed cause or motive as a hypothesis.
- **How** did it unfold? Summarize the supported sequence or mechanism and identify any missing links.

Give each supporting detail one place in the body. The Timeline shows sequence, Findings explains what the evidence supports, and the Summary gives the outcome. Use these sections where they serve the objective and scale them to the available evidence.

- **Scope and coverage**. State the objective, reviewed time bounds, sources, methods, parser or clock assumptions, and collection gaps. Give imported, filtered, searched, and classified scopes separately when relevant. Distinguish Found, Not found in the checked scope, Not observable in this collection, and Unknown.
- **Timeline**. List significant events with time, event description, and citations. State the clock basis. Use parsed local time within one source and verified time offsets for comparison across sources. Use source timeline extrema or dated records to support time bounds. Use record positions for file order. Retain fractional seconds and long identifiers where they affect sequencing or correlation. Call observed endpoints the earliest or latest recorded events.
- **Findings and assessment**. Reuse saved Findings. Distinguish logged operations, hypotheses, possible intent, and verified outcomes. If a linked operation precedes the event proposed as its cause, make that ordering explicit. Verify the meaning of cited fields and corroborate links across records with relevant identifiers. Explain material conflicting evidence and alternatives.
- **Impact and response**. Describe verified effects, observed extent, and remaining exposure. Give scoped measurements when available. Separate completed response or recovery actions and their verified effects from actions still in progress or proposed. State when impact or response status could not be assessed.
- **Open questions and next steps**. Say what remains unresolved and what evidence or action could resolve it. Include an owner, priority, or due date when provided, and refer to saved case tasks where applicable.

For triage, partial work, or a scoped no-finding result, keep the body brief and state what was checked and the limits of each conclusion.

## Draft, review, and publish

1. Before drafting, reopen relevant saved Findings and measurements with `lia_case_state` using `finding_id` and `query_id`. Use the saved Finding's kind, claim, and review status. Correct it in the case if new evidence changes the claim. Cite saved measurements for material counts and negative searches. Check their selectors, capture windows, count basis, omissions, and observability. When reporting how many records received a label, measure the effective classification with that label as a filter. Use actual `[F#]`, `[E#]`, and `[Q#]` citations and code for literal IDs. Check bare-token warnings in context. Resolve malformed citations from actual case references.
2. Write a concise draft with `lia_work_write` using a relative `.md` `path` and Markdown `content`. For a longer report, save an initial section, then append one section at a time with `append: true` and the latest `expected_sha256`. If finishing later, record the draft path in the open reporting task.

   Use saved values directly in the draft. Put each insert on its own line, with blank lines around it. `{{lia:count Q3}}` inserts the saved matching-record count and its citation. `{{lia:table Q8 rows=2,5}}` inserts selected saved group or keyword-count rows with scope and capture limits. Choose 1–20 distinct row numbers relative to the saved window, starting at 1. Select captured rows only. Ordinary Markdown remains available.

3. Call `lia_report_review` with the draft `path` to start or resume. Follow its `review_state` and copy `next_args` for pages. Use `detail` for a full Finding or measurement. Pick the record values that the main conclusion depends on, such as an identifier linking two sources, a recorded outcome, or the bounds of a gap. Copy a `check` from `available_fields` or `clock_checks` and set `equals` to the value asserted in the draft. After paging, batch these `checks` using `field_check_args` or supply `add_checks: true`, `path`, and either `snapshot` or the raw draft `expected_sha256`. Use `fields` or the source schema when the claim needs a different field. Review the interpretation, causal links, and uncertainty against the cited evidence separately.
4. To correct a failed check, use its `replace_check` template and supply the intended `equals`. Inspect its actual value or suggested schema when needed. For an unsupported claim, explain the uncertainty in the draft and copy that statement as the `reason` in `resolve_checks`. Resume review by path after an edit. Failed attempts remain in the audit record.

   - To edit a passage, use `lia_work_read` with `start_line` and `line_count`. In `lia_work_write`, pass the returned `sha256` as `expected_sha256` and use `replace_lines` entries with `start_line`, `end_line`, and `content`. A unique passage also supports exact `replace: {old, new}`.
   - Follow `citation_warning_next_args` as needed. To repair an intended citation, pass the draft SHA as `expected_sha256`, copy the editable warning's `byte_offset` into `citation_fixes`, and list its individual `references`, such as `["E12", "E14"]`. Verify each reference and its relevance.

5. When the review is publishable, call `lia_finalize_report` with its `next_args` and a title. Set `no_findings: true` for an explicit no-finding outcome and describe the checked scope. After success, give the destination, main outcome, and material limits. When more checks add no evidence and the draft remains blocked, save the unresolved questions and draft path for a later continuation.
