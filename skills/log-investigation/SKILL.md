---
name: log-investigation
description: Follow a lead through nearby events and related sources, build a timeline, and test competing explanations using record evidence.
---

# Investigate a lead

1. Form a testable hypothesis from a specific observation. Record its source, record ID, and timestamp uncertainty.
2. Search before and after the observed time and compare nearby events. Widen the search when the source or selected window provides insufficient context.
3. Search related sources using identifiers such as a user, host, session, or path. Check whether identifiers are shared, reassigned, or only unique within one source.
4. Build a timeline and document the evidence for each relationship. Proximity alone provides weak evidence of causation. Check independent evidence and look for a plausible competing explanation.
5. Save findings, supporting and conflicting records, and the next concrete tasks. Record search bounds and gaps to make the work repeatable.

On resume or after a conversation branch changes, read the current case state and open tasks. Check an interrupted operation's reported ID before submitting a new mutation. Page through results with the same filters and use original evidence when validating a claim.

Use `lia_export_records` for a bounded JSONL page in the case work directory. Keep the record and source IDs, indexed SHA-256, original positions, and capture status alongside any formatted columns. Continue with `next_after_id`, the same selector and order, and a new output filename.
