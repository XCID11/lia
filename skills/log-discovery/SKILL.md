---
name: log-discovery
description: Identify relevant log sources and choose an examination scope supported by the available data.
---

# Discover sources

- On resume, check the current request against saved case state and inventory changes. Identify which sources belong to this phase. Defer later phases, unrelated sources and optional classification.
- Identify sources that can answer the investigation question. Use their metadata and a bounded sample to understand the record layout, event identifiers and clock.
- Keep available, indexed and examined scope distinct. Describe where a sample came from and treat its field coverage and time range as provisional.
- Use a reported event or time as a lead to verify. Start with a bounded window and enough surrounding context to interpret it. For open-ended triage, compare distinct activity types and time windows. High-volume groups can hide rare changes on later pages. Check the remaining buckets or page through relevant groups before narrowing scope.
- Expand the examination when a boundary, unavailable source or coverage gap could materially change the conclusion. Limit negative results to the scope actually searched.
