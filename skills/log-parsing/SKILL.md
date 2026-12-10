---
name: log-parsing
description: Identify record boundaries, extract searchable fields, and normalize timestamps while retaining uncertainty and source references.
---

# Parse logs

1. Determine what constitutes one record. Quoted fields can span lines, and several records can describe the same event. Preserve shared identifiers for correlation.
2. Compare samples across each source. Give fields descriptive names where their role is supported and neutral names where their meaning is unclear.
3. Keep the original timestamp alongside any normalized value. Normalize using verified offsets. Leave unknown offsets or ambiguous dates unresolved, and document which timestamp a field represents.
4. Use the supported declarative parser settings. Test representative and malformed inputs and track invalid records, unknown timestamps, and records excluded by filters.
5. Compare imported counts and representative evidence references with the original. Keep raw evidence available when the parser is incomplete.

Preview a proposed parser and filters before applying them to a large input. Review the preview's examined records, parsing failures, unknown timestamps, and exclusions. Save and explain any relevant changes to the settings so another investigator can repeat the import. Use the case work area for derived files and keep their source references alongside them.
