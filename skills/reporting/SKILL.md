---
name: reporting
description: Document findings, source coverage, evidence references, and open questions in a Markdown investigation report.
---

# Write the report

Use these sections when they add information:

- **Objective and scope**. Summarize the question, reviewed time bounds, sources, and case constraints.
- **Findings**. State observed facts and cite record IDs. Explain interpretations, confidence, and conflicting evidence.
- **Timeline**. Include relevant events with verified offsets, using the original timestamp form when offsets are unknown.
- **Coverage**. Give imported, filtered, searched, and classified scopes separately. Identify parser limitations, unknown times, and unavailable sources.
- **Open questions**. Record unresolved hypotheses and next investigative tasks.

Write canonical citations in visible Markdown prose, such as [F12] for Finding 12 and [E42] for record 42. Supply every cited Finding in `finding_ids` and every directly cited record in `evidence`. Records already linked to a cited Finding may be cited without repeating their IDs in `evidence`. Keep examples or literal log content in code spans or code blocks so they stay separate from citations. If no Finding was made, explain the checked scope and limitations and set `no_findings` when saving a report with no Findings or evidence. Include sensitive excerpts only when they help explain a Finding. Confirm the saved report and tell the investigator its destination.
