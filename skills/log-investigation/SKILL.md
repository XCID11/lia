---
name: log-investigation
description: Investigate an objective through observations, competing explanations, evidence checks, and saved case state.
---

# Investigate the evidence

1. For broad triage, examine rare changes and exceptions within common activity across the full period. A first page can show only routine examples. Regroup a relevant subset by another attribute to expose differences. For a focused request, stay within its scope. Confirm important observations against the original records and identify the fields and clocks that support them.
2. Form testable explanations for those observations. Include plausible routine explanations. Identify what each explanation predicts and what evidence would weaken it.
3. Choose checks that distinguish the explanations. For derived events, inspect embedded details for references to source records. Search distinct references in the supplied logs before deferring to external evidence. Check identifier scope, repeated copies, roles and clocks. Trace material changes forward to subsequent use and outcomes. Identify what a reported success covers. Check for evidence of the resulting state before inferring an effect.
4. Seek supporting and conflicting records. Test the exact subject, action and interval of a negative claim. Search for counterexamples beyond the initial sample. A missing link to one session or object says nothing about other activity by the same subject. Check whether the source could record the event during the interval. Account for coverage gaps, exclusions and parsing failures before drawing a negative conclusion.
5. Update the explanation as new evidence arrives. Identify what was observed, what the records support about its outcome, and what remains a hypothesis.
6. Save useful progress in the case. Record material observations and their citations as Findings, measurements that support conclusions as saved results, and unresolved checks worth resuming as ToDos. When links matter, save each identifier as a separate Entity and cite the evidence for each Relation. Label inferences. Sharing a record does not establish identity or causation.

On resume, pick up the current task from saved work. If the objective is answered, deliver the requested result with explicit limits. Otherwise identify the claim still in doubt and the new evidence that could settle it. Refine saved Findings when their evidence changes.
