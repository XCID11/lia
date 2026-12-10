---
name: evtxecmd
description: Investigate Windows event exports from EvtxECmd, checking fields, channel coverage, timestamps, and exporter provenance.
---

# Investigate EvtxECmd exports

1. Establish the export format and provenance from supplied metadata, a console summary, or representative records. EvtxECmd can produce different layouts. When the exporter is uncertain, describe the observed layout and keep its provenance uncertain. Record the input EVTX files, exporter version, filters, and skipped records when known.
2. Use `lia_preview_import` or `lia_sources` with `schema: true` for a sampled view. Check actual paths, types, and values for `Channel`, `Provider`, `EventId`, `Computer`, and `TimeCreated` where present. Combine channel, provider, and event ID. Match an event ID as a string or number according to its parsed type. Scope external record IDs to their source, host, and channel. Cite LIA record IDs for evidence.
3. Verify timestamp basis and parser settings. Preserve `TimeCreated` as recorded when an offset is unresolved. Use the source-local search in `log-parsing` for a window on one source's clock. Check export and import limits, including time filters, event exclusions, parse failures, and inaccessible records, before reaching a negative conclusion.
4. Inspect available payload fields before using them in a selector. Columns such as `MapDescription`, `UserName`, `RemoteHost`, `ExecutableInfo`, and `PayloadData1` through `PayloadData6` can depend on the exporter map. Verify meanings against the actual event payload or the applicable export documentation. Payload text, structured values, and redacted or omitted fields make different analyses possible. Preserve original evidence links for any derived representation.
5. For process events, verify the child's parent PID against the candidate parent's PID in the actual payload. Reconcile hexadecimal and decimal representations and check the host and process lifetime. For authentication, cite the recorded IP and workstation separately. Logon IDs and timestamps help narrow searches within their time and host scope.

When investigating service creation, check collected channels and audit policy. Report System channel Service Control Manager event 7045 as **Not observable** in a Security-only export. Evaluate Security event 4697 as separate evidence, subject to its own audit policy and coverage.
