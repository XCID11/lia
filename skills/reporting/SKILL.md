---
name: reporting
description: Write, review, and publish a concise incident or investigation report with citations and a 5W1H summary.
---

# Write the report

## Incident report format

Write the saved report in plain English, including its title, headings, and body. Switch languages only when the operator explicitly names a different language for the report. A request written in another language still gets an English report unless it specifies the report language. Summarize messages in the report language and cite the original record. Preserve exact identifiers and timestamps when they matter.

Start with a descriptive title and a **Summary** of one to three sentences. Give the conclusion, the main evidence, and the most important limit. Use 5W1H as a checklist. Cover what happened, when and where it was observed, who or what was involved, and why and how it happened if known. Mark material unknowns and hypotheses explicitly.

Use short sentences and direct verbs. For a simple investigation, write two sections. Use **Summary** for the decision and its main limit. Use **Evidence and scope** for up to four short bullets with the supporting records and exact search conditions. End the narrative after those bullets. For a larger investigation, use the sections below as needed. Use a table when the reader needs to compare events or counts.

- **Scope and coverage**. Give the sources, searched time window, clock basis, and any parser assumptions, exclusions, or collection gaps that affect the conclusion. Separate observed results, zero matches in the searched records, unobservable activity, and unknown outcomes. For example, write “The search found no matching records. A collection gap leaves the outcome unknown.”
- **Timeline**. Cite significant events and use observed timestamp extrema for time ranges. Use verified offsets across sources and keep time-zone-unknown values on their source clock. Retain precision where it affects the sequence.
- **Findings and assessment**. Reuse saved Findings. Distinguish logged actions, inferred intent, and verified outcomes. Support links with identifiers and chronology. State material conflicting evidence and alternatives.
- **Impact and response**. Include verified effects and actions taken when relevant. Give the scope of any estimate and identify work still underway.
- **Open questions**. Give the next check that can resolve each material unknown. Reference saved tasks and include an owner or due date when available.

## Draft, review, and publish

1. Before drafting, reopen relevant saved Findings and measurements with `lia_case_state` using `finding_id` and `query_id`. Use the saved Finding's kind, claim, and review status. Correct it in the case if new evidence changes the claim. Cite saved measurements for material counts and negative searches. Check their selectors, capture windows, count basis, omissions, and observability. When reporting how many records received a label, measure the effective classification with that label as a filter. Use actual `[F#]`, `[E#]`, and `[Q#]` citations and code for literal IDs. Check bare-token warnings in context. Resolve malformed citations from actual case references.
2. Write a concise draft with `lia_work_write` using a relative `.md` `path` and Markdown `content`. For a longer report, save an initial section, then append one section at a time with `append: true` and the latest `expected_sha256`. If finishing later, record the draft path in the open reporting task.

   For a single count, report the saved value inline with its `[Q#]` citation. Use inserts for a standalone measurement or table. Put each insert on its own line with blank lines around it. `{{lia:count Q3}}` inserts the saved count and citation. `{{lia:table Q8 rows=2,5}}` inserts up to 20 distinct captured rows, numbered from 1 within the saved window.

3. Call `lia_report_review` with the draft `path` to start or resume. Follow its `review_state` and copy `next_args` for pages. Use `detail` for a full Finding or measurement. Pick the record values that the main conclusion depends on, such as an identifier linking two sources, a recorded outcome, or the bounds of a gap. Copy a `check` from `available_fields` or `clock_checks` and set `equals` to the value asserted in the draft. After paging, batch these `checks` using `field_check_args` or supply `add_checks: true`, `path`, and either `snapshot` or the raw draft `expected_sha256`. Use `fields` or the source schema when the claim needs a different field. Review the interpretation, causal links, and uncertainty against the cited evidence separately.
4. Check that every section adds information. Remove repeated claims and rewrite double negatives as direct statements. To correct a failed check, use its `replace_check` template and supply the intended `equals`. For an unsupported claim, explain the uncertainty in the draft and copy that statement as the `reason` in `resolve_checks`. Resume review by path after an edit. Failed attempts remain in the audit record.

   - To edit a passage, use `lia_work_read` with `start_line` and `line_count`. In `lia_work_write`, pass the returned `sha256` as `expected_sha256` and use `replace_lines` entries with `start_line`, `end_line`, and `content`. A unique passage also supports exact `replace: {old, new}`.
   - Follow `citation_warning_next_args` as needed. To repair an intended citation, pass the draft SHA as `expected_sha256`, copy the editable warning's `byte_offset` into `citation_fixes`, and list its individual `references`, such as `["E12", "E14"]`. Verify each reference and its relevance.

5. When the review is publishable, call `lia_finalize_report` with its `next_args` and a title. Set `no_findings: true` for an explicit no-finding outcome and describe the checked scope. After success, give the destination, main outcome, and material limits. When more checks add no evidence and the draft remains blocked, save the unresolved questions and draft path for a later continuation.
