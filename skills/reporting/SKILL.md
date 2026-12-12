---
name: reporting
description: Write, review, and publish a structured incident investigation report with evidence citations.
---

# Decide whether to draft

For a broad review, compare the strongest finding with independent leads across the full period. Use any investigation_leads as examples. A complete scan can still hide groups or omit requested fields. If another check could change the verdict, scope or impact, investigate it before writing. For a focused question, stay within its scope. Describe material limits and external follow-up explicitly.

# Write the report

Write the saved report in plain English unless the operator explicitly requests another report language. Copy identifiers and timestamps exactly. A number alone establishes no unit or currency. Preserve bare values and state when units are unknown.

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

Distinguish records indexed, scope searched and examples examined individually. Cite a saved [Q#] for the population counted. For a full source use indexed min/max. For a subset use its matching time_bounds. File order can differ from chronology. Cite bounds and gaps, including records with unknown times.

## 3. Timeline

Use the table for significant observed events on one comparable clock. Name its basis and preserve precision and original offsets. Put events on incomparable clocks in the note below the table. If events cannot be dated, give a brief explanation.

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

1. Reopen relevant Findings and measurements in `lia_case_state`. Correct saved claims when the evidence changes. Put each actual ID in its own brackets, including tables and appendices, as in [E#] [F#] [Q#]. Avoid ranges, bare IDs and backticks. Cite a saved count or group for totals and negative results. A saved search page supports returned rows only. Check omissions and use effective labels for classification totals.
2. Save the draft with `lia_work_write`. Append long sections and edit only the affected passages or citations. Use saved measurement inserts for aggregate tables. Compare each timeline timestamp with its cited record, including fractional seconds. Separate events at different times. Use clock checks for material claims of order. Equal timestamps leave order open unless other evidence resolves it.
3. Send `checks` with the first `lia_report_review` for values that could change the conclusion, such as the subject, target, time or result. A repeated type label can match even when the actor is wrong. Compare fields directly for links. Equality alone cannot establish identity or cause. Inspect actual matches in review coverage, including clock checks. Compare E references and Q filters with the claims. Test negative conclusions for counterexamples.
4. Publication readiness covers mechanical checks only. Reconcile the summary, timeline and impact. Separate configured behavior, observed execution and demonstrated effects. A success status alone may leave the effect unknown. Cite evidence of the effect itself before calling it verified. Resolve material questions the logs can answer. Review edits again before `lia_finalize_report`. Cite relevant Findings even for negative conclusions. Use `no_findings` when there are no citations. After publication, give the report location, outcome and material limits. If blocked, save the draft path and unresolved questions.
