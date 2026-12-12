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
| Investigation time range | <Examined bounds or Unknown> |
| Time basis | <Verified offsets, source-local clocks, or Unknown> |
| Report generation date | <Known generation date or Unknown> |

## 1. Executive Summary

Summarize the objective, key observation, conclusion, material impact, and main uncertainty. Use 5W1H as a checklist. Keep the same subject, scope and units as the evidence. If the log shows only a configuration change, write “configured to” and state whether execution and impact were observed. Similar labels alone cannot establish identity.

## 2. Investigation Scope and Methodology

Distinguish the records indexed, the scope searched or aggregated, and the examples examined individually. Give the time basis, exclusions and parsing limits. Cite the original records that establish collection bounds or gaps, including any source used only for that purpose.

## 3. Timeline

Use the table for significant observed events on one comparable clock. Name its basis and preserve precision and original offsets. Put events on incomparable clocks in the note below the table. If events cannot be dated, give a brief explanation.

| Timestamp | System or entity | Event | Evidence reference |
| --- | --- | --- | --- |
| <Exact source timestamp> | <Observed subject> | <Observed event> | [E#] |

**Source-local events** <For incomparable clocks, give the source, exact local time, event, citation, and limit on comparison.>

## 4. Findings and Analysis

Reuse saved Findings. Cite the specific original record for quotes and field values. Check any claimed order against the stated clock or source positions. Give the interpretation, conflicting evidence and material uncertainty. Label hypotheses and verified outcomes.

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
3. Review the current draft with `lia_report_review`. Include field checks for important values. When a link depends on equal identifiers across two records, compare the two fields directly using the second evidence ID and field as the expected value. Equality alone cannot establish identity or cause. Verify that intended citations appear in `direct_citations`. Compare E sources and lines and Q filters with each claim. Check negatives for counterexamples and name the affected subset, including in the impact section. Assess interpretation and causality yourself. Correct unsupported claims or explain the uncertainty, then review the revised draft.
4. A publishable draft passed mechanical checks. Reconcile the outcome, summary and impact with the timeline. Keep the certainty of attempts, outcomes and authorization consistent throughout. Revisit material open tasks that the logs can answer. After any edits, review again before `lia_finalize_report`. Cite relevant Findings even for negative or undetermined outcomes. For a report without citations, explicitly acknowledge the absence of cited Findings. After publication, give the report location, outcome, and material limits. If publication remains blocked, save the draft path and unresolved questions.
