const numbers = new Intl.NumberFormat();

const titles = {
  case_state: "Case state",
  export_records: "Export records",
  finalize_report: "Publish report",
  index_source: "Index file",
  inspect_source: "Inspect file",
  preview_import: "Preview parser",
  sample_source: "Sample file",
  source_no_finding: "Review file",
  work_read: "Read work file",
  work_write: "Save work file",
};

function object(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

function list(value) {
  return Array.isArray(value) ? value : [];
}

function text(value) {
  return typeof value === "string" ? value : "";
}

function preview(value, length = 104) {
  const cleaned = text(value).replace(/\s+/gu, " ").trim();
  return cleaned.length > length ? cleaned.slice(0, length).trimEnd() + "…" : cleaned;
}

function label(value) {
  return text(value).replaceAll("_", " ").replace(/^./u, (first) => first.toUpperCase());
}

function id(value) {
  return Number.isSafeInteger(value) && value > 0 ? value : null;
}

function count(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function quantity(value, unit, plural = unit + "s") {
  return numbers.format(value) + " " + (value === 1 ? unit : plural);
}

function node(tag, className, ...children) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.append(...children.flat().filter((child) => child != null && child !== ""));
  return element;
}

function quote(value) {
  return "“" + preview(value) + "”";
}

function evidenceIds(entry, input) {
  return [...new Set([...list(entry.references), ...list(input.evidence)].map(id).filter(Boolean))];
}

function recordLinks(ids, onEvidence, limit = ids.length) {
  return ids.slice(0, limit).map((value) => {
    const label = "Record #" + value;
    if (!onEvidence) return node("span", "", label);
    const button = node("button", "link-button", label);
    button.type = "button";
    button.addEventListener("click", () => onEvidence(value));
    return button;
  });
}

function sourceName(source, sourceLabel) {
  const value = id(source);
  if (value == null) return "";
  return preview(sourceLabel?.(value)) || "source #" + value;
}

function predicateText(predicate, exact = false, depth = 0) {
  const value = object(predicate);
  if (depth > 2) return "…";
  switch (value.op) {
    case "text":
      return text(value.text) ? "text contains " + quote(value.text) : "";
    case "regex":
      return text(value.pattern) ? "text matches " + quote(value.pattern) : "";
    case "field": {
      const key = text(value.path) ? "path " + preview(value.path, 80) : preview(value.field, 50);
      if (!key) return "";
      const operand = text(value.value_json) || (exact ? text(value.value) : JSON.stringify(value.value));
      return operand ? key + " = " + preview(operand, 64) : key;
    }
    case "and":
    case "or": {
      const terms = list(value.terms);
      const joiner = value.op === "and" ? " AND " : " OR ";
      const first = terms.slice(0, 3).map((term) => predicateText(term, exact, depth + 1)).filter(Boolean);
      if (terms.length > 3) first.push("…");
      return first.length ? "(" + first.join(joiner) + ")" : "";
    }
    case "not": {
      const term = predicateText(value.term, exact, depth + 1);
      return term ? "NOT " + term : "";
    }
    default:
      return "";
  }
}

function criteria(parts, filters, canonical) {
  if (id(filters.id)) parts.push("record #" + filters.id);
  if (text(filters.text)) parts.push("text contains " + quote(filters.text));
  const predicate = predicateText(canonical ?? filters.where, Boolean(canonical));
  if (predicate) parts.push(predicate);
  if (text(filters.from)) parts.push("from " + preview(filters.from));
  if (text(filters.to)) parts.push("before " + preview(filters.to));
  if (text(filters.local_from)) parts.push("from " + preview(filters.local_from) + " (source-local)");
  if (text(filters.local_to)) parts.push("before " + preview(filters.local_to) + " (source-local)");
  const classes = list(filters.classification).filter((value) => typeof value === "string");
  if (classes.length) parts.push("classification " + classes.join(", "));
}

function selector(filters, sourceLabel) {
  const within = object(filters.within);
  const inherited = object(within.scope);
  const source = sourceName(filters.source ?? inherited.source, sourceLabel);
  const parts = [];
  if (filters.within) {
    parts.push("selected group");
    criteria(parts, inherited, within.canonical_where);
  }
  criteria(parts, filters);
  return { target: source || "indexed records", criteria: parts.join(" · ") };
}

function grouping(group) {
  if (text(group.field)) return preview(group.field);
  const fields = list(group.fields).map((value) => preview(value, 56)).filter(Boolean);
  if (fields.length) return fields.join(", ");
  const paths = list(group.paths).map((value) => preview(value, 80)).filter(Boolean);
  if (paths.length) return "path" + (paths.length === 1 ? " " : "s ") + paths.join(", ");
  if (text(group.local_interval)) return "source-local " + preview(group.local_interval, 16);
  if (text(group.interval)) return "UTC " + preview(group.interval, 16);
  if (text(group.pattern)) return "pattern " + quote(group.pattern);
  if (group.exact === true) return "exact message";
  return "normalized message";
}

function fileTarget(input) {
  const paths = [...list(input.paths), input.path].map((value) => text(value)).filter(Boolean);
  if (paths.length === 0) {
    const file = id(input.id);
    return file == null ? "file" : "file #" + file;
  }
  const parts = paths[0].split(/[/\\]/u).filter(Boolean);
  const name = preview(parts.at(-1) || paths[0]);
  return paths.length > 1 ? name + " and " + quantity(paths.length - 1, "other path") : name;
}

export function describeActivity(entry, { activeOperationId, sourceLabel } = {}) {
  const tool = text(entry.tool);
  const args = object(entry.arguments);
  const input = object(args.input ?? args);
  const result = object(entry.result);
  const operation = object(entry.operation);
  // A compacted audit entry can omit one selector or an entire input.
  // Do not present the missing criteria as an unrestricted search.
  const hasInputs = Boolean(entry.arguments) && args.omitted !== true
    && !args.omitted_fields && !Object.values(input).some(value => value?.omitted === true);
  const returned = count(entry.result_count);
  const total = count(result.total);
  const finding = tool === "finding" ? id(result.id) : null;
  const report = tool === "finalize_report" ? id(result.report_id) : null;
  const status = operation.status === "uncertain"
    || (operation.status === "in_progress" && operation.id !== activeOperationId)
    ? "outcome_unknown" : operation.status || (entry.error ? "failed" : "");
  const elapsed = operation.id && !operation.finished_at ? null : count(entry.duration_ms);
  const reason = preview(input.reason, 180);
  const target = () => selector(input, sourceLabel);
  const title = titles[tool] || label(tool) || "Operation";
  let summary = "";
  let resultLabel = "";
  let totalMissing = false;

  switch (tool) {
    case "query": {
      const {target: scope, criteria} = target();
      if (hasInputs) summary = "Search " + scope + (criteria ? " where " + criteria : "");
      if (returned != null) resultLabel = quantity(returned, "record") + " returned";
      if (total != null) resultLabel += (resultLabel ? " · " : "") + quantity(total, "match", "matches") + " total";
      totalMissing = returned != null && total == null;
      break;
    }
    case "group": {
      const {target: scope, criteria} = target();
      if (text(input.snapshot)) summary = "Continue grouped results";
      else if (hasInputs) summary = "Group " + scope + " by " + grouping(input) + (criteria ? " · " + criteria : "");
      if (returned != null) resultLabel = quantity(returned, "group") + " returned";
      if (total != null) resultLabel += (resultLabel ? " · " : "") + quantity(total, "group") + " total";
      totalMissing = returned != null && total == null;
      break;
    }
    case "count": {
      const {target: scope, criteria} = target();
      const patterns = list(input.patterns).length;
      if (hasInputs) summary = (patterns ? "Check " + quantity(patterns, "pattern") + " in " : "Count ")
        + scope + (criteria ? " where " + criteria : "");
      if (returned != null) resultLabel = patterns || !hasInputs
        ? quantity(returned, "record") + " in scope" : quantity(returned, "matching indexed record");
      break;
    }
    case "classify": {
      const action = input.action;
      const classification = id(input.id) ? " #" + input.id : "";
      const decision = text(input.status);
      if (action === "undo") summary = "Revoke classification" + classification;
      else if (action === "revise") summary = "Revise classification" + classification + (decision ? " to " + decision : "");
      else if (hasInputs && (action === "preview" || action === "set")) {
        const scope = selector(object(input.selector), sourceLabel);
        summary = (action === "preview" ? "Preview classification" : "Classify") + " · " + scope.target
          + (scope.criteria ? " where " + scope.criteria : "") + (decision ? " as " + decision : "");
        if (returned != null) resultLabel = quantity(returned, "record") + " in scope";
      }
      break;
    }
    case "finding":
    case "entity":
    case "todo":
      summary = preview(input.title, 180);
      if (!summary && tool === "todo" && id(input.id)) {
        summary = "Task #" + input.id + (text(input.status) ? " → " + label(input.status) : "");
      }
      break;
    case "inventory":
      if (hasInputs && list(input.paths).length) summary = "Discover files in " + fileTarget(input);
      else if (text(input.path)) summary = "Filter file inventory by " + quote(input.path);
      if (returned != null) resultLabel = quantity(returned, "file");
      break;
    case "index_source":
    case "inspect_source":
    case "sample_source":
    case "preview_import":
    case "source_no_finding":
      if (hasInputs) summary = title + " · " + fileTarget(input);
      if (tool === "index_source" && returned != null) resultLabel = quantity(returned, "record") + " indexed";
      break;
    case "finalize_report":
      summary = preview(input.title, 180) || preview(input.path);
      break;
    case "read": {
      const ids = [...list(input.ids), input.id].map(value =>
        /^E[1-9][0-9]{0,18}$/.test(text(value)) ? value.slice(1) : id(value)).filter(Boolean);
      if (ids.length) summary = "Read " + (ids.length === 1 ? "record #" + ids[0] : quantity(ids.length, "record"));
      if (returned != null) resultLabel = quantity(returned, "record") + " returned";
      break;
    }
    default:
      summary = preview(input.title, 180) || preview(input.path);
      if (returned != null) resultLabel = quantity(returned, "result");
      break;
  }

  return {
    title, summary, status, resultLabel, totalMissing, reason, elapsed, finding, report,
    references: evidenceIds(entry, input),
  };
}

function activityTime(value) {
  const timestamp = text(value);
  if (!timestamp) return null;
  const date = new Date(timestamp);
  const time = Number.isNaN(date.getTime()) ? timestamp : date.toISOString().slice(11, 19) + " UTC";
  return Object.assign(node("time", "cell-mono activity-time", time), { dateTime: timestamp, title: timestamp });
}

function statusPill(value) {
  if (!value || value === "completed") return null;
  const tone = value === "failed" ? "danger" : "warning";
  return node("span", "pill " + tone, label(value));
}

function actorLabel(value) {
  if (!["analyst", "model", "runtime"].includes(value)) return null;
  return node("span", "activity-actor", label(value));
}

function linkedResult(kind, value) {
  const label = kind === "findings" ? "Finding" : "Report";
  return Object.assign(node("a", "", label + " #" + value), { href: "#" + kind + "/" + value });
}

export function renderActivity(items, options = {}) {
  const {compact = false, onDetails, onEvidence} = options;
  if (!items.length) return node("p", "empty", "No activity for this view.");
  return node("ol", "item-list activity-list", items.map((entry) => {
    const details = describeActivity(entry, options);
    const links = recordLinks(details.references, onEvidence, 3);
    if (details.references.length > links.length) links.push(node("span", "", "…"));
    const finding = details.finding && linkedResult("findings", details.finding);
    const report = details.report && linkedResult("reports", details.report);
    const button = !compact && onDetails && node("button", "quiet-button activity-details", "Details");
    if (button) {
      button.type = "button";
      button.setAttribute("aria-label", "Details for " + details.title + " operation #" + entry.id);
      button.addEventListener("click", () => onDetails(entry));
    }
    const summary = details.summary && node("div", "item-title activity-summary", details.summary);
    const total = !compact && details.totalMissing
      ? node("span", "activity-total", entry.tool === "group" ? "Group total unavailable" : "Match total unavailable") : null;
    const countLine = details.resultLabel || total || finding || report || links.length
      ? node("div", "item-meta activity-results", details.resultLabel, total, finding || null, report || null, links) : null;
    return node("li", "activity-item",
      node("div", "item-meta activity-meta", activityTime(entry.started_at),
        node("strong", "", details.title), actorLabel(entry.actor),
        details.elapsed == null ? null : numbers.format(details.elapsed) + " ms",
        statusPill(details.status), entry.truncated ? node("span", "pill", "Truncated") : null, button || null),
      summary || null, countLine,
      details.reason ? node("div", "item-body activity-reason", "Reason · " + details.reason) : null,
      entry.error ? node("p", "item-body activity-error", preview(entry.error, 250)) : null,
    );
  }));
}

export function renderActivityDetails(entry, options = {}) {
  const details = describeActivity(entry, options);
  const sections = [
    node("div", "item-meta", activityTime(entry.started_at),
      actorLabel(entry.actor), details.elapsed == null ? null : numbers.format(details.elapsed) + " ms", statusPill(details.status),
      entry.truncated ? node("span", "pill", "Truncated") : null),
    entry.error ? node("p", "item-body activity-error", entry.error) : null,
    details.references.length ? node("div", "item-tag-row", recordLinks(details.references, options.onEvidence)) : null,
    node("h3", "", "Stored arguments"),
    entry.arguments == null
      ? node("p", "hint", "No stored arguments are available.")
      : node("pre", "log-full", JSON.stringify(entry.arguments, null, 2)),
  ];
  if (Object.keys(object(entry.result)).length) {
    sections.push(node("h3", "", "Stored result metadata"), node("pre", "log-full", JSON.stringify(entry.result, null, 2)));
  }
  return node("section", "activity-detail", sections);
}
function elapsed(ms) {
  if (ms == null) return "";
  if (ms < 1000) return ms + " ms";
  if (ms < 60000) return (ms / 1000).toFixed(1) + " s";
  return Math.floor(ms / 60000) + " min " + Math.floor(ms / 1000 % 60) + " s";
}

function traceDate(value) {
  return value.slice(0, 10) + " " + value.slice(11, 19) + " UTC";
}

function traceRun(run, linked) {
  const name = "Run #" + run.id + (run.model ? " · " + run.model : "");
  const title = linked
    ? Object.assign(node("a", "trace-title", name), { href: "#traces/" + run.id })
    : node("h2", "trace-title", name);
  return node("div", "trace-run", title,
    node("div", "item-meta", [traceDate(run.started_at), run.provider, elapsed(run.duration_ms)].filter(Boolean).join(" · ")),
    node("span", "pill " + (run.status === "completed" ? "good" : run.status === "failed" ? "danger" : "warning"),
      label(run.status)));
}

function toolLine(entry) {
  if (entry.kind === "skill.read") return node("div", "trace-action", "Read skill", node("code", "", entry.name));
  return node("div", "trace-action", node("code", "", entry.tool || "Tool"),
    entry.status === "completed" ? node("span", "hint", "Completed") : statusPill(entry.status),
    entry.code ? node("span", "activity-error", label(entry.code)) : null);
}

function traceSteps(entries) {
  const steps = [];
  let current;
  for (const entry of entries) {
    const action = ["tool.status", "skill.read"].includes(entry.kind);
    if (action && current && (entry.request === current.request || entry.kind === "skill.read")) {
      current.body.append(toolLine(entry));
      continue;
    }
    current = null;
    const body = node("div", "trace-body");
    const heading = node("div", "item-meta activity-meta");
    if (entry.kind === "provider.completion") {
      const title = entry.request ? "Response " + entry.request : "Model response";
      const calls = entry.calls ? quantity(entry.calls, "tool call") : "";
      const stop = entry.stop === "toolUse" || entry.stop === "stop" ? ""
        : entry.stop === "length" ? "Output limit" : label(entry.stop);
      heading.append(node("strong", "", title), [calls, elapsed(entry.duration_ms), stop].filter(Boolean).join(" · "));
      if (entry.thinking) body.append(node("p", "trace-quote", node("b", "", "Reasoning"), entry.thinking));
      if (entry.text) body.append(node("p", "trace-quote", node("b", "", "Reply"), entry.text));
      const notices = [
        entry.unavailable ? "Response text unavailable" : entry.truncated ? "Partial capture" : "",
        entry.redacted ? "Redacted" : "",
      ].filter(Boolean);
      if (notices.length) body.append(node("p", "hint", notices.join(" · ")));
      current = { request: entry.request, body };
    } else if (entry.kind === "session.compacted") {
      heading.append(node("strong", "", "Context compacted"));
    } else if (entry.kind === "run.finished") {
      heading.append(node("strong", "", "Run " + entry.status));
      if (id(entry.report_id)) heading.append(linkedResult("reports", entry.report_id));
      else if (entry.report_status) heading.append("Report " + entry.report_status);
      if (entry.delivery_errors) body.append(node("p", "activity-error",
        quantity(entry.delivery_errors, "trace delivery error") + ". History may be incomplete."));
    } else if (action) {
      if (entry.request) heading.append("Response " + entry.request);
      body.append(toolLine(entry));
    }
    if (heading.childNodes.length) body.prepend(heading);
    steps.push(node("li", "trace-step", activityTime(entry.at), body));
  }
  return node("ol", "item-list trace-steps", steps);
}

export function renderTraces(data, runId) {
  if (!runId) {
    if (!data.items.length) return node("p", "empty", "No model traces recorded for this case.");
    return node("ol", "item-list trace-runs", data.items.map(run => node("li", "", traceRun(run, true))));
  }
  if (!data.run) return node("p", "empty", "This run is unavailable.");
  return node("div", "", traceRun(data.run, false),
    node("p", "trace-note", "Excerpts show up to 480 characters each. Reasoning appears only when recorded as text."),
    data.items.length ? traceSteps(data.items) : node("p", "empty", "No recorded steps for this run."));
}
