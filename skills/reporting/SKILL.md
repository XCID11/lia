---
name: reporting
description: Write, review, and publish a structured incident investigation report with evidence citations.
---

# Decide whether to draft

For a broad review, compare the strongest finding with independent leads across the full period. Compare retrieved examples in `investigation_leads` with saved Findings and open questions. Preserve independent material observations even if they do not fit the leading explanation. Skip unrelated examples. Before deferring a question to external evidence, search the supplied records for distinctive names or identifiers from the finding. Follow material changes beyond the initial time window to check for later use or effects. For a focused question, stay within its scope. Describe material limits and external follow-up explicitly.

# Write the report

Write the saved report in plain English unless the operator explicitly requests another report language. Copy identifiers and timestamps from records or saved results. A conversation summary cannot establish either. Bracket every citation separately, including in tables and the appendix. A number alone establishes no unit or currency. Preserve bare values and state when units are unknown.

## Default report template

Use the full structure in order, including for preliminary, benign, no-finding, and incomplete investigations. Shorten only on explicit request. The outcome describes incident evidence. For a factual question alone, answer it directly in the summary and use **Undetermined** if incident assessment is outside scope. A verified count alone cannot confirm an incident. Limit negative outcomes to observable scope. Report status and incident status are independent.

```markdown
# <Concise investigation title>

| Field | Value |
| --- | --- |
| Investigation outcome | <Confirmed Incident / Suspicious Activity / Not Detected Within Examined Scope / Undetermined> |
| Report status | <Preliminary / Final> |
| Incident status | <Ongoing / Resolved / Unknown> |
| Affected systems | <Systems with observed effects or Not Established> |
| Investigation time range | <Examined minimum and maximum on the stated clock, or Unknown> |
| Time basis | <Verified offsets, source-local clocks, or Unknown> |
| Report generation date | <Known generation date or Unknown> |

## 1. Executive Summary

Summarize the objective, key observation, conclusion, material impact, and main uncertainty. Use 5W1H as a checklist. Keep the same subject, scope and units as the evidence. If the log shows only a configuration change, write “configured to” and state whether execution and impact were observed. Similar labels alone cannot establish identity.

## 2. Investigation Scope and Methodology

Distinguish records indexed, scope searched and examples examined individually. Cite a saved [Q#] for the population counted. A text search counts matching records. Repeated mentions within one record count once. For a full source use indexed min/max. For a subset use its matching time_bounds. Cite bounds and gaps, including records with unknown times.

## 3. Timeline

Sort by observed time even when file order differs. Use a separate row for each event with a different time. Copy only the cited timestamp into the time cell, including precision and original offset. State the clock basis outside the cell. Leave unanchored times source-local. Use UTC only with evidence for the conversion. Describe incomparable clocks and missing times below the table.

| Timestamp | System or entity | Event | Evidence reference |
| --- | --- | --- | --- |
| <Exact source timestamp> | <Observed subject> | <Observed event> | [E#] |

**Source-local events** <For incomparable clocks, give the source, exact local time, event, citation, and limit on comparison.>

## 4. Findings and Analysis

Reconcile each cited Finding with its linked records and the draft. If they disagree, check the originals and correct whichever is wrong. Use `lia_edit_node` for stale Findings. Cite the original for specific values and link any supporting [Q#] in the Finding itself. Label interpretations, counterevidence and uncertainty.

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

## Draft, review, and publish

1. Reopen relevant Findings and measurements in `lia_case_state`. Correct saved claims when the evidence changes. Cite individual references as [E#] [F#] [Q#]. Cite a saved count or group for totals. A search page supports only the rows returned. Use effective labels for classification totals.
2. Save the draft with `lia_work_write`. For long reports, append sections using the latest draft hash and start each new section with a blank line. Edit only affected passages or citations. For a zero-match claim, put the exact count’s `measurement_insert.zero` on its own line between blank lines. Check the selector against the claim. If coverage or observability is uncertain, state that limitation.
3. Use `lia_report_review` checks on the records that establish **who did what to whom and with what result**. Check full identifiers in their own roles before quoting any fragment. Compare fields directly for claimed links. Times and type codes alone cannot establish roles or outcomes. Check unfamiliar codes against a trusted reference or leave their meaning open. Inspect field coverage gaps and read truncated claims in full.
4. Compare `query_scope` with each linked claim. Review time warnings and unassessed rows. Equal timestamps leave order open. A time conflict can mean the wrong event was cited. Check the whole claim against the original. Correct or withdraw it wherever repeated, including saved Findings. Batch confirmed citation fixes. Review the changed draft.
5. Mechanical readiness leaves the conclusions to you. Use `investigation_review` and `before_publish` to check material gaps against the objective. Reconcile saved Findings, measurements and open questions with the summary and impact. Add missing checks for decisive claims. A successful operation alone may leave its intended effect unverified. Cite the effect itself or qualify it consistently throughout. Resolve material questions the logs can answer and describe remaining limits. If blocked, save the draft path and open questions.
6. Call `lia_finalize_report` alone as the last action. Successful publication ends the turn and LIA shows the saved location. If publication fails, resolve the reported issue before retrying.
