---
name: reporting
description: Answer focused questions briefly with evidence and any required structured output. Review and publish the report. A full incident template is optional for broad reviews.
---

# Answer the current request first

For focused questions, write one short answer per requested item with adjacent citations. Aim for 150–350 words plus any required data block, unless the operator asks for more detail. Save a single complete Markdown draft now with `lia_work_write`. Continue an existing draft only when asked or when correcting a material issue.

This page contains the complete review and publication procedure. Skip the optional next page unless the operator wants a broad incident report. Reuse saved measurements. If time is limited, publish a concise preliminary report with explicit gaps. Preserve unresolved conflicts. Never bypass a failed check.

# Write the report

Write the saved report in plain English unless the operator explicitly requests another report language. Copy identifiers and timestamps from records or saved results. A conversation summary cannot establish either. Bracket every citation separately, including in tables and the appendix. A number alone establishes no unit or currency. Preserve bare values and state when units are unknown.

## Scope and format

Stay within this phase. Omit the incident template for targeted work. Include the decisive observation, its adjacent citations, any counterevidence and the limit on the conclusion. State the examined population, material coverage gaps and unresolved questions briefly. Avoid speculative causes, impact and recommendations outside the request.

Preserve any required machine-readable block exactly, including delimiters, field names, order, types and the specified unknown value. Keep citations and explanatory prose outside the block unless the schema calls for them. For a data-only body supply exactly that structure. LIA appends its own audit footer on publication.

Write one checkable claim per sentence and place each [E#], [Q#] or [F#] beside that claim. For direct observations use literal field=value with exact spelling. Cite both records of a link. Say “same session” or “same process” only after matching the scoped key and checking for reuse. Use “before” and “after” only for ordered events on comparable clocks. Separate observed outcomes from hypotheses.

For exact values in structured logs, put a standalone paragraph such as `{{lia:fields E7 /timestamp /id}}` between blank lines. Use a real E number and one to eight existing scalar JSON Pointers. LIA substitutes the verified fields and citation during review and publication. Keep this outside tables, code and the operator’s JSON answer. When continuing a prior Finding cite its actual [F#] as well as originals.

Before submission, check each requested field against the current draft. Include the precise original timestamps for every requested event. State which identities are joined, any missing period, what was actually observed and what remains unknown. If the evidence cannot establish approval, cause or absence, omit the unsupported conclusion and explain that limit.

## Draft, review, and publish

1. Check prior reads for material observations missing from the draft. Reuse available values and reopen missing details with `lia_case_state` or `lia_read`. Correct saved claims when the evidence changes. Use separate plain [E#] [F#] [Q#] citations. Avoid ranges. Cite a saved count or group for totals. A search page supports only the rows returned. Use effective labels for classification totals.
2. Save the draft with `lia_work_write`. For long reports, append sections using the latest draft hash and start each new section with a blank line. Edit only affected passages or citations. For a zero-match claim, put the exact count’s `measurement_insert.zero` on its own line between blank lines. Check the selector against the claim. If coverage or observability is uncertain, state that limitation.
3. Send `path` with 1–8 real `checks` together. Omit `add_checks` on a fresh review. Never submit `add_checks` alone. When no field applies to the cited records, explain why in `no_field_checks_reason` with the path. This cannot waive mismatches. Check the central claim first. In `lia_report_review`, compare each asserted actor, target and outcome with its own field. Set `role` and take the expected value from the **draft**. For a link, compare the full identifier fields across records. Use suggested comparisons only when the fields share meaning and scope. Reuse applicable checks from saved observations. A type or description alone cannot establish who acted or what changed. Verify each link on its own record. Never borrow a value from an adjacent event. Leave unfamiliar meanings open without a trusted reference.

   Example for two records with different field names. Use the actual selectors, values and evidence IDs for this investigation.
   ```json
   {"path":"report.md","checks":[
     {"evidence_id":1,"field":"sender","role":"actor","equals":"A"},
     {"evidence_id":1,"field":"recipient","role":"target","equals":"B"},
     {"evidence_id":1,"field":"transfer","equals":{"evidence_id":2,"field":"reference"}},
     {"evidence_id":2,"field":"state","role":"outcome","equals":"accepted"}
   ]}
   ```
4. Inspect `claim_review` issues against the originals. For `claims_pending`, use `lia_work_read` on the indicated lines, correct or withdraw contradictory claims with `lia_work_write`, then review the new revision. Check `query_scope` for subject, selector and period. A zero requires a complete count of that exact scope. Check identifiers, field literals, Finding links, time warnings and unassessed rows. Equal times leave order open.
5. Follow `next_args` for repairs. When correcting a field name, keep the original expected value. Add unrelated comparisons separately. Correct or qualify unsupported claims wherever repeated. Review each revision. Copy `recheck_args` alone to repeat prior matches. Compare the methodology with `verification_scope`. Inspect `investigation_review` and `before_publish`. Reopen only specific unresolved claims. If blocked, save the draft path and open questions.
6. Call `lia_finalize_report` alone as the last action. Successful publication ends the turn and LIA shows the saved location. If publication fails, resolve the reported issue before retrying.

<!-- optional-reference -->

## Default report template

Use the full structure for broad incident reviews unless the operator specifies another format. The outcome describes incident evidence. A verified count alone cannot confirm an incident. Limit negative outcomes to observable scope. Report status and incident status are independent.

In the opening English table, keep `{{lia:range}}` for one full indexed source. For a specific source use `{{lia:range S2}}`. For a subset use `{{lia:range Q3}}` with a complete saved count without patterns. Substitute actual IDs. Review the rendered endpoints. For other scopes or translated headers, write the supported range and clock yourself or use Unknown.

```markdown
# <Concise investigation title>

| Field | Value |
| --- | --- |
| Investigation outcome | <Confirmed Incident / Suspicious Activity / Not Detected Within Examined Scope / Undetermined> |
| Report status | <Preliminary / Final> |
| Incident status | <Ongoing / Resolved / Unknown> |
| Affected systems | <Systems with observed effects or Not Established> |
| Investigation time range | {{lia:range}} |
| Time basis | <Verified offsets, source-local clocks, or Unknown> |
| Report generation date | <Known generation date or Unknown> |

## 1. Executive Summary

Summarize the objective, key observation, conclusion, material impact, and main uncertainty. Use 5W1H as a checklist. Keep the same subject, scope and units as the evidence. If the log shows only a configuration change, write “configured to” and state whether execution and impact were observed. Similar labels alone cannot establish identity.

## 2. Investigation Scope and Methodology

Distinguish the indexed population, scope searched, individual reads and specific field comparisons. Describe how you investigated. Leave verification totals to LIA's published receipt. Verifying original bytes does not verify every field or claim. Cite the saved [Q#] for each material count, including zero. A text search counts matching records, once per record. Include gaps and records with unknown times.

## 3. Timeline

Sort by observed time even when file order differs. Use a separate row for each event with a different time. Copy only the cited timestamp into the time cell, including precision and original offset. State the clock basis outside the cell. Leave unanchored times source-local. Use UTC only with evidence for the conversion. Describe incomparable clocks and missing times below the table.

| Timestamp | System or entity | Event | Evidence reference |
| --- | --- | --- | --- |
| <Exact source timestamp> | <Observed subject> | <Observed event> | [E#] |

**Source-local events** <For incomparable clocks, give the source, exact local time, event, citation, and limit on comparison.>

## 4. Findings and Analysis

Use descriptive headings. Never assign local F numbers. Cite a saved Finding as [F#] after checking its title, body and links. Reconcile it with the draft and originals, using `lia_edit_node` for stale Findings. Cite the original for specific values and link any supporting [Q#] in the Finding itself. Label interpretations, counterevidence and uncertainty.

## 5. Root Cause and Attack Analysis

Describe supported causes and attack activity. State what remains unestablished and what evidence would clarify it.

## 6. Impact Assessment

Identify affected systems, accounts, services, or data. Separate verified effects from potential effects. Rate severity only with a defensible basis.

## 7. Incident Response Status

Describe known response actions and whether they were logged, reported by the operator, or verified. State when response status is unknown.

## 8. Recommendations and Next Steps

Propose prioritized checks or mitigations tied to findings or gaps. Include owners or dates when known.

## 9. Limitations and Open Questions

List material unresolved questions, the limits affecting them, and the evidence needed to answer them.

## Appendix

### A. Evidence

Summarize key [E#], [F#], and [Q#] references. The companion `.evidence.json` is the authoritative structured receipt.

### B. Indicators

Distinguish ordinary observed identifiers from evidence-backed indicators of compromise. State when no relevant indicators were established.
```
