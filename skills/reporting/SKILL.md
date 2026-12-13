---
name: reporting
description: Write, review, and publish a structured incident investigation report with evidence citations.
---

# Start with a working draft

When a report is requested, write the supported findings to a working draft now with `lia_work_write`, or continue the existing draft. Include independent observations within scope. Mark material gaps. The examples in `investigation_leads` are optional.

During review, pursue a gap only if a specific check could change a claim or conclusion. Reuse saved measurements. For example, check later records for a disputed outcome before requesting outside evidence. Leave unresolved questions explicit. A draft can be revised before publication.

# Write the report

Write the saved report in plain English unless the operator explicitly requests another report language. Copy identifiers and timestamps from records or saved results. A conversation summary cannot establish either. Bracket every citation separately, including in tables and the appendix. A number alone establishes no unit or currency. Preserve bare values and state when units are unknown.

## Default report template

Use the full structure in order, including for preliminary, benign, no-finding, and incomplete investigations. Shorten only on explicit request. The outcome describes incident evidence. For a factual question alone, answer it directly in the summary and use **Undetermined** if incident assessment is outside scope. A verified count alone cannot confirm an incident. Limit negative outcomes to observable scope. Report status and incident status are independent.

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

Distinguish records indexed, scope searched and examples examined individually. Cite a saved [Q#] for the population counted. A text search counts matching records. Repeated mentions within one record count once. Distinguish indexed coverage from the period actually examined. Include gaps and records with unknown times.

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

1. Check prior reads for material observations missing from the draft. Reuse available values and reopen missing details with `lia_case_state` or `lia_read`. Correct saved claims when the evidence changes. Use separate plain [E#] [F#] [Q#] citations. Avoid ranges. Cite a saved count or group for totals. A search page supports only the rows returned. Use effective labels for classification totals.
2. Save the draft with `lia_work_write`. For long reports, append sections using the latest draft hash and start each new section with a blank line. Edit only affected passages or citations. For a zero-match claim, put the exact count’s `measurement_insert.zero` on its own line between blank lines. Check the selector against the claim. If coverage or observability is uncertain, state that limitation.
3. Check the central claim first. In `lia_report_review`, compare each asserted actor, target and outcome with its own field. Set `role` and take the expected value from the **draft**. For a link, compare the full identifier fields across records. Use suggested comparisons only when the fields share meaning and scope. Reuse applicable checks from saved observations. A type or description alone cannot establish who acted or what changed. Verify each link on its own record. Never borrow a value from an adjacent event. Leave unfamiliar meanings open without a trusted reference.

   Example for two records with different field names. Use the actual selectors, values and evidence IDs for this investigation.
   ```json
   {"checks":[
     {"evidence_id":1,"field":"sender","role":"actor","equals":"A"},
     {"evidence_id":1,"field":"recipient","role":"target","equals":"B"},
     {"evidence_id":1,"field":"transfer","equals":{"evidence_id":2,"field":"reference"}},
     {"evidence_id":2,"field":"state","role":"outcome","equals":"accepted"}
   ]}
   ```
4. If `next_args` includes `retry_decode`, copy it alone to recheck the original values. Resolve an unsupported claim as unverified only after withdrawing or qualifying that specific claim. Compare each count's stated period with `query_scope`. Recount or correct the wording when the bounds differ. Check `identifier_review` against the exact record supporting each literal. Inspect time warnings and unassessed rows. Equal times leave order open. A conflict can mean the wrong event was cited. Correct or withdraw the whole claim wherever repeated, including saved Findings. Review the changed draft.
5. Inspect `investigation_review` and `before_publish` for gaps. Zero role checks or record pairs means those comparisons were not made. For role literals absent from cited lines, check that any paraphrase preserves the field meaning. Narrow unsupported claims throughout the report. Read truncated claims in full. Reconcile Findings and measurements with the summary and impact. Describe unresolved limits. Avoid blanket statements that all claims were verified. Core checks submitted values only. If blocked, save the draft path and open questions.
6. Call `lia_finalize_report` alone as the last action. Successful publication ends the turn and LIA shows the saved location. If publication fails, resolve the reported issue before retrying.
