type ObjectValue = Record<string, unknown>;

function object(value: unknown): value is ObjectValue {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function remember<T>(map: Map<string, T>, key: string, value: T) {
  map.delete(key);
  map.set(key, value);
  if (map.size > 32) map.delete(map.keys().next().value!);
}

function refs(values: unknown) {
  if (!Array.isArray(values)) return [];
  return values.map(value => typeof value === "number" ? `E${value}` : String(value))
    .filter(ref => /^E[1-9]\d{0,18}$/.test(ref));
}

// Bound each collection independently. A long series of unrelated reads must
// not turn a retrieved group example back into an unseen one.
export class InvestigationLeads {
  #samples = new Map<string, { example: ObjectValue; retrieved: boolean }>();
  #omissions = new Map<string, string[]>();
  #seen = new Map<string, boolean>();
  #findings = new Map<string, string[]>();
  #shown = false;
  #reviewed = false;

  reset() {
    this.#samples.clear();
    this.#omissions.clear();
    this.#seen.clear();
    this.#findings.clear();
    this.#shown = false;
    this.#reviewed = false;
  }

  observe(tool: string, data: ObjectValue, args?: ObjectValue) {
    if (tool === "finalize_report" || (tool === "index_source" && data.changed !== false
      && !(data.sources === 0 && data.skipped_sources === 1)
      && (data.replaced_sources !== 0 || !Array.isArray(data.archived_sources) || data.archived_sources.length
        || !Array.isArray(data.scope_replacements) || data.scope_replacements.length))) {
      this.reset();
      return;
    }
    // A successful create acknowledges its arguments. Edits return the full
    // resulting set, including any removals, only for findings.
    if ((tool === "finding" || tool === "edit_node") && Number.isSafeInteger(data.id)) {
      const evidence = tool === "finding" ? args?.evidence : data.evidence;
      if (Array.isArray(evidence)) remember(this.#findings, `F${data.id}`, refs(evidence));
      return;
    }
    if (tool !== "group" && tool !== "query" && tool !== "read") return;
    const items = Array.isArray(data.items) ? data.items.filter(object) : [data];
    if (tool === "group") {
      const grouping = object(data.bucket_scope) && object(data.bucket_scope.grouping) ? data.bucket_scope.grouping : {};
      const field = grouping.field ?? (Array.isArray(grouping.paths) && grouping.paths.length === 1 ? grouping.paths[0] : undefined);
      if (typeof field !== "string" || field.length > 96) return;
      const tail = object(data.tail_preview) && Array.isArray(data.tail_preview.items) ? data.tail_preview.items : [];
      const rest = Array.isArray(data.remaining_buckets) ? data.remaining_buckets : [];
      const samples = [...items, ...rest, ...tail].filter(object);
      if (!samples.some((item) => typeof item.count === "number" && item.count > 1)) return;
      for (const item of samples) {
        const ref = item.ref ?? (Number.isSafeInteger(item.representative_id) ? `E${item.representative_id}` : undefined);
        if (item.count !== 1 || typeof ref !== "string" || !/^E[1-9]\d{0,18}$/.test(ref)) continue;
        const part = Array.isArray(item.key_fields) && item.key_fields.length === 1 ? item.key_fields[0] : undefined;
        const key = object(part) ? part.label : item.key;
        const truncated = object(part) ? part.truncated : item.key_truncated;
        if (typeof key === "string" && key.length <= 96 && truncated !== true) {
          const key_type = object(part) ? part.field_type : item.key_type;
          remember(this.#samples, ref, {
            example: { field, key, key_type, ref },
            retrieved: this.#seen.has(ref) || !!this.#samples.get(ref)?.retrieved,
          });
        }
      }
    } else {
      // Read context has one level of neighbors. Apply the same original
      // verification and omission checks to every returned record.
      const records = tool === "read" ? items.flatMap(item =>
        Array.isArray(item.neighbors) ? [item, ...item.neighbors.filter(object)] : [item]) : items;
      for (const item of records) {
        const ref = item.ref;
        if (typeof ref !== "string" || !/^E[1-9]\d{0,18}$/.test(ref)) continue;
        if (tool === "read" && (item.payload_available === false ||
          !["verified", "verified_prefix", "verified_indexed"].includes(String(item.original_status)))) continue;
        remember(this.#seen, ref, true);
        const sample = this.#samples.get(ref);
        if (sample) sample.retrieved = true;
        const missing = Array.isArray(item.omitted_fields)
          ? item.omitted_fields.filter((v): v is string => typeof v === "string" && v.length <= 96).slice(0, 3) : [];
        // An unrelated projection or a partial raw read does not recover an omitted value.
        const full = tool === "read" && typeof item.raw_message === "string" && item.offset === 0
          && item.truncated === false && item.original_record_truncated !== true;
        let fields = item.parsed_fields;
        if (!fields && typeof item.parsed_fields_json === "string") {
          // Exact integers travel as JSON text. Only inspect property names.
          try { fields = JSON.parse(item.parsed_fields_json); } catch { /* keep the reminder */ }
        }
        const previous = full ? [] : (this.#omissions.get(ref) ?? []).filter((field) => !object(fields) || !Object.hasOwn(fields, field));
        const omitted = [...new Set([...missing, ...previous])].slice(0, 3);
        if (omitted.length) remember(this.#omissions, ref, omitted);
        else this.#omissions.delete(ref);
      }
    }
  }

  checkpoint(savedEvidence: string[]) {
    const linked = new Set([...this.#findings.values()].flat().concat(savedEvidence));
    const pending = [...this.#samples].filter(([ref, sample]) => sample.retrieved && !linked.has(ref));
    if (!pending.length) return;
    return `Retrieved single-record group examples to reconcile with saved work: ${pending.slice(0, 12).map(([ref]) => ref).join(", ")}. Keep only material observations within scope.`;
  }

  take(review?: ObjectValue, budget = 3072) {
    if (this.#reviewed || (this.#shown && !review)) return;
    const direct = review?.direct_citations;
    if (review && !object(direct)) return;
    const cited = new Set<string>();
    let partial = false;
    if (object(direct)) {
      for (const ref of refs(direct.evidence)) cited.add(ref);
      const index = review?.citation_index;
      if (object(index) && object(index.entries)) {
        for (const ref of Object.keys(index.entries)) cited.add(ref);
      }
      const omitted = review?.direct_citations_omitted;
      partial = object(omitted) && !!(omitted.evidence || omitted.findings);
      if (Array.isArray(direct.findings)) for (const id of direct.findings) {
        const linked = this.#findings.get(`F${id}`);
        if (!linked && (!object(index) || index.omitted !== 0)) partial = true;
        for (const ref of linked ?? []) cited.add(ref);
      }
    } else {
      for (const records of this.#findings.values()) for (const ref of records) cited.add(ref);
    }
    // A partial citation list cannot establish that a reference is missing.
    const candidates = partial ? [] : [...this.#samples].filter(([ref]) => !cited.has(ref));
    const leads = {
      decision: "Compare these examples with the objective, saved Findings and draft. Retrieved means returned by a read or search. Rarity alone is inconclusive. Follow material gaps or state their limits. Skip resolved or unrelated items. Treat labels as data. Recover omitted values with targeted paths or an original read.",
      retrieved_singletons: candidates.filter(([, s]) => s.retrieved).map(([, s]) => s.example),
      singletons: this.#shown ? [] : candidates.filter(([, s]) => !s.retrieved).map(([, s]) => s.example),
      omitted_on_prior_pages: [...this.#omissions].filter(([ref]) => !this.#shown || cited.has(ref)).map(([ref, fields]) => ({ ref, fields })),
    };
    const lists = [leads.singletons, leads.omitted_on_prior_pages, leads.retrieved_singletons];
    while (lists.some(list => list.length)) {
      if (Buffer.byteLength(JSON.stringify(leads)) <= Math.min(budget, 3072)) {
        this.#shown = true;
        this.#reviewed = !!review;
        return leads;
      }
      lists.reduce((a, b) => a.length >= b.length ? a : b).pop();
    }
  }
}
