---
name: reporting
description: Write, review, and publish a structured incident investigation report with evidence citations.
---

# Write the report

Write the saved report in plain English unless the operator explicitly requests another language for the report. Use the chosen language for the title, headings, and body. Summarize source messages in that language, cite the original records, and retain relevant identifiers and timestamps.

## Default report template

Use the complete structure below, in order, for incident and general log investigations. Use it for preliminary reports, benign explanations, no findings, and incomplete evidence. Use a shorter report only at the operator's explicit request. Replace the guidance with case-specific text. State the conclusion once in the summary and put measurements, event details, and unresolved questions in their respective sections. A single sentence can cover a section with little or no evidence.

```markdown
# <Concise investigation title>

| Field | Value |
| --- | --- |
| Investigation outcome | <Confirmed Incident / Suspicious Activity / Not Detected Within Examined Scope / Undetermined> |
| Report status | <Preliminary / Final> |
| Incident status | <Ongoing / Resolved / Unknown> |
| Affected systems | <Systems with observed effects or Not Established> |
| Investigation time range | <Examined bounds or Unknown> |
| Time basis | <Verified offsets, source-local clocks, or Unknown> |
| Report generation date | <Known generation date or Unknown> |

## 1. Executive Summary

In a short paragraph, state why the investigation was performed, what was observed, the conclusion, material impact, and the main uncertainty. Use 5W1H as a checklist. Leave exact query conditions and detailed coverage bounds to the body.

## 2. Investigation Scope and Methodology

State the objective, sources and systems, available and examined ranges, measured record counts, and relevant search, parsing, grouping, or correlation methods. Explain timestamp assumptions, exclusions, and coverage gaps. Distinguish the available dataset from the part actually examined. Verify collection gaps and their bounds against the relevant coverage records. Report measured totals and verified event types separately.

## 3. Timeline

Use this table for significant observed events that share a comparable clock basis. Name that basis and order those events chronologically. Preserve timestamp precision and source offsets. Put events on incomparable clocks in the separate note below the table. If no significant events can be dated, replace the table with a brief explanation.

| Timestamp | System or entity | Event | Evidence reference |
| --- | --- | --- | --- |

**Source-local events** <Include this note when events use a clock outside the table's basis. Give their source, exact time, event, citation, and the limit on comparison.>

## 4. Findings and Analysis

Give each significant finding its own entry. State the facts with citations, the interpretation, and any conflicting evidence or material uncertainty. Reuse saved Findings. Distinguish observations, inferences, hypotheses, and verified outcomes.

## 5. Root Cause and Attack Analysis

Assess demonstrated causes and relevant activity, such as entry, privilege changes, movement, persistence, or data access, where supported. State what is unestablished and what evidence could clarify it. An investigation may establish a benign explanation or leave the presence of an incident undetermined.

## 6. Impact Assessment

Identify affected systems, accounts, services, or data where established. Distinguish verified effects from potential effects. Describe confidentiality, integrity, or availability impact when supported. Give a severity rating only with its defensible basis.

## 7. Incident Response Status

Summarize known containment, remediation, recovery, or verification. Identify whether each action was observed in logs, reported by the operator, or independently verified, including effectiveness where known. If response information is unavailable, state that the status could not be determined.

## 8. Recommendations and Next Steps

Prioritize specific proposed checks or mitigations tied to a finding, uncertainty, or risk. Give an owner or due date when available. Use proposed wording for work that has yet to be performed.

## 9. Limitations and Open Questions

Identify the material unresolved questions and the collection, parser, or clock limits that affect them. Say what evidence could resolve each question. Refer to scope details already given above.

## Appendix

### A. Evidence

Briefly point to the key [E#], [F#], and [Q#] references. The companion .evidence.json is the authoritative structured receipt. Summarize the evidence here and keep raw records in their original sources.

### B. Indicators

List only identifiers material to the investigation. Label ordinary observations as such. Identify an indicator of compromise only when evidence supports that interpretation. State briefly when no relevant indicators were established.
```

Choose metadata from evidence. Use one listed value for the outcome and each status. Put qualifications in the body. Use **Confirmed Incident** for a supported incident and **Suspicious Activity** for specific observations that warrant investigation. Use **Not Detected Within Examined Scope** for a supported negative result within a stated observable scope. Use **Undetermined** when the available evidence falls short of answering the objective. Decide report status separately from incident status. A final report can leave incident status unknown. Use a table only when it helps compare populated entries. For example, write “The search found no matching records. A collection gap leaves the outcome unknown.”

## Draft, review, and publish

1. Before drafting, reopen relevant saved Findings and measurements with `lia_case_state` using `finding_id` and `query_id`. Use the saved Finding's kind, claim, and review status. Correct it in the case if new evidence changes the claim. Cite saved measurements for material counts and negative searches. Check their selectors, capture windows, count basis, omissions, and observability. When reporting how many records received a label, measure the effective classification with that label as a filter. Use actual `[F#]`, `[E#]`, and `[Q#]` citations and code for literal IDs. Check bare-token warnings in context. Resolve malformed citations from actual case references.
2. Write a concise draft with `lia_work_write` using a relative `.md` `path` and Markdown `content`. For a longer report, save an initial section, then append one section at a time with `append: true` and the latest `expected_sha256`. If finishing later, record the draft path in the open reporting task.

   For a single count, report the saved value inline with its `[Q#]` citation. Use inserts for a standalone measurement or table. Put each insert on its own line with blank lines around it. `{{lia:count Q3}}` inserts the saved count and citation. `{{lia:table Q8 rows=2,5}}` inserts up to 20 distinct captured rows, numbered from 1 within the saved window.

3. Call `lia_report_review` with the draft `path` to start or resume. Follow its `review_state` and copy `next_args` for pages. Use `detail` for a full Finding or measurement. Pick the record values that the main conclusion depends on, such as an identifier linking two sources, a recorded outcome, or the bounds of a gap. Copy a `check` from `available_fields` or `clock_checks` and set `equals` to the value asserted in the draft. After paging, batch these `checks` using `field_check_args` or supply `add_checks: true`, `path`, and either `snapshot` or the raw draft `expected_sha256`. Use `fields` or the source schema when the claim needs a different field. Review the interpretation, causal links, and uncertainty against the cited evidence separately.
4. Before publishing, verify the requested language, report structure, and scope of each conclusion. Check that each timeline table contains a single comparable clock basis. Remove repeated claims and rewrite double negatives as direct statements. To correct a failed check, use its `replace_check` template and supply the intended `equals`. For an unsupported claim, explain the uncertainty in the draft and copy that statement as the `reason` in `resolve_checks`. Resume review by path after an edit. Failed attempts remain in the audit record.

   - To edit a passage, use `lia_work_read` with `start_line` and `line_count`. In `lia_work_write`, pass the returned `sha256` as `expected_sha256` and use `replace_lines` entries with `start_line`, `end_line`, and `content`. A unique passage also supports exact `replace: {old, new}`.
   - Follow `citation_warning_next_args` as needed. To repair an intended citation, pass the draft SHA as `expected_sha256`, copy the editable warning's `byte_offset` into `citation_fixes`, and list its individual `references`, such as `["E12", "E14"]`. Verify each reference and its relevance.

5. When the review is publishable, call `lia_finalize_report` with its `next_args` and a title. For an explicit no-finding outcome, set `no_findings: true`. Describe the checked scope and cite relevant records and measurements with `[E#]` and `[Q#]`. After success, give the destination, main outcome, and material limits. When more checks add no evidence and the draft remains blocked, save the unresolved questions and draft path for a later continuation.
