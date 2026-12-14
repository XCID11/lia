---
name: log-investigation
description: Investigate an objective through observations, competing explanations, evidence checks, and saved case state.
---

# Investigate the evidence

Track each requested answer with its source, exact selector, supporting records, strongest conflicting evidence and remaining uncertainty. Stay within the requested phase. Prior case conclusions are leads to verify.

1. For broad triage, examine rare changes and exceptions within common activity across the full period. A first page can show only routine examples. Regroup a relevant subset by another attribute to expose differences. For a focused request, stay within its scope. Confirm important observations against the original records and identify the fields and clocks that support them.
2. Form testable explanations for those observations. Include plausible routine explanations. Identify what each explanation predicts and what evidence would weaken it.
3. Test what distinguishes the explanations. Read the relevant named fields together. For a material change, compare activity involving the same subject and affected object before and after it. Check the relevant populations and denominators. Follow associated records even if field names change. Verify the initiator and result separately. Verify identifier scope and reuse. A missing value cannot corroborate a link. For derived events, look up referenced originals in the supplied logs.
4. Seek supporting and conflicting records. Test the exact subject, action and interval of a negative claim. Search for counterexamples beyond the initial sample. A missing link to one session or object says nothing about other activity by the same subject. Check whether the source could record the event during the interval. Absence of a recorded reversal alone cannot prove a state persisted. Account for coverage gaps, exclusions and parsing failures before drawing a negative conclusion.
5. Update the explanation as new evidence arrives. Identify what was observed, what the records support about its outcome, and what remains a hypothesis.
6. Save a concise Finding when a material observation is established. Use `lia_finding` checks for the claimed roles and links while the source is in view. If they fail, reconsider the title and body together. Save supporting measurements and keep unresolved checks worth resuming as ToDos. When links matter, keep distinct identifiers as separate Entities and cite the evidence for each Relation.

## Test the link

- Compare both originals side by side. Match a local process or session ID with the same host, boot and lifetime. Check session account conflicts. Prefer a unique process identifier when available. For an account, verify its authoritative ID and domain or tenant. For a request, check the service or host and any end-to-end trace ID.
- Search the allowed population for the same key with a different scope, outcome or owner. Check both directions for multiple candidates. Name conflicting evidence alongside supporting evidence. If a necessary field is missing, report the possible association and the missing check.
- For typed fields, combine exact `op=field` predicates with `op=and` and `terms`. Inspect `lia_sources` with `schema:true` and the source ID before guessing a path. Use `lia_count` with the same conditions for totals. Compare the denominator with covered, filtered, unknown-time and failed records.
- After a failed or unchanged check, choose a different observable that could change the conclusion. Reuse an existing measurement or stop that line of inquiry when none remains.

On resume, pick up the current task from saved work. If the objective is answered, deliver the requested result with explicit limits. Otherwise identify the claim still in doubt and the new evidence that could settle it. Refine saved Findings when their evidence changes.
