---
name: reporting
description: Write, review, and publish a structured incident investigation report with evidence citations.
---

# Write the report

Write the saved report in plain English unless the operator explicitly requests another report language. Keep relevant identifiers and timestamps exact.

## Default report template

Use the full structure in order, including for preliminary, benign, no-finding, and incomplete investigations. Use a shorter report only if explicitly requested. Choose metadata from the evidence. Record a negative outcome only within an observable scope. Use **Undetermined** when the evidence cannot answer the objective. Report status and incident status are independent. Give a brief limitation wherever evidence is unavailable.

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

Summarize the objective, key observation, conclusion, material impact, and main uncertainty. Use 5W1H as a checklist.

## 2. Investigation Scope and Methodology

Describe the sources, available and examined ranges, measured counts, and methods. Give the time basis and any supported collection gaps, exclusions, or parsing limits.

## 3. Timeline

Use the table for significant observed events on one comparable clock. Name its basis and preserve precision and original offsets. Put events on incomparable clocks in the note below the table. If events cannot be dated, give a brief explanation.

| Timestamp | System or entity | Event | Evidence reference |
| --- | --- | --- | --- |

**Source-local events** <For incomparable clocks, give the source, exact local time, event, citation, and limit on comparison.>

## 4. Findings and Analysis

Reuse saved Findings. Give each finding's cited observations, interpretation, and material uncertainty or conflicting evidence. Label hypotheses and verified outcomes.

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

1. Reopen relevant Findings and measurements in `lia_case_state`. Correct saved claims when the evidence changes. Cite actual `[E#]`, `[F#]`, and `[Q#]` references and format literal IDs as code. Support material counts and negative results with saved measurements whose scope, count basis, and omissions fit the claim. Use effective labels for classification totals.
2. Save and revise the current Markdown draft with `lia_work_write`. Use saved measurement inserts for aggregate tables. Put detailed evidence in its relevant section and keep the summary concise.
3. Review the current draft with `lia_report_review`. Read its summary and retrieve any details needed to assess the claims. Use field checks to compare important values asserted in the draft with cited records. Assess interpretation and causal links yourself. Correct unsupported claims or explain the uncertainty, then review the revised draft.
4. Use `lia_finalize_report` when the current draft is publishable. Cite relevant Findings even for negative or undetermined outcomes. For a report without citations, explicitly acknowledge the absence of cited Findings. After publication, give the report location, outcome, and material limits. If publication remains blocked, save the draft path and unresolved questions.
