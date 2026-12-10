import { renderGraph } from "./graph.js";

const views = {
  overview: ["Overview", "Sources, evidence, and investigation progress."],
  inventory: ["Inventory", "Discovered files, indexing status, and review notes."],
  sources: ["Sources", "Imported files and their fingerprints."],
  groups: ["Event groups", "Recurring events and representative records."],
  timeline: ["Timeline", "Search log messages and follow records back to their source."],
  findings: ["Findings", "Observations, hypotheses, and their supporting records."],
  graph: ["Graph", "Explore relationships among entities and findings."],
  classifications: ["Classifications", "Decisions, their evidence, and the import batches they cover."],
  todos: ["To-do", "Track outstanding investigation work."],
  activity: ["Activity", "Operations recorded by the investigation runtime."],
  reports: ["Reports", "Saved reports for this workspace."],
};

const content = document.querySelector("#content");
const refreshButton = document.querySelector("#refresh");
const cancelButton = document.querySelector("#cancel-scan");
const cancelError = document.querySelector("#cancel-error");
const drawer = document.querySelector("#evidence");
const drawerContent = document.querySelector("#evidence-content");
const number = new Intl.NumberFormat();
const pageSize = 40;
const metadataViews = new Set(["overview", "inventory", "sources"]);
let accessHeaders = {};

function readDashboardAccess() {
  const fragment = /^#access=([0-9a-f]{64})$/.exec(location.hash);
  if (fragment) {
    sessionStorage.setItem("lia-dashboard-access", fragment[1]);
    history.replaceState(null, "", location.pathname + location.search);
  }
  const token = sessionStorage.getItem("lia-dashboard-access");
  accessHeaders = token ? { Authorization: "Lia " + token } : {};
}

let snapshot = {};
let lastStateBody;
let stateRequest;
let stateError;
let generation = 0;
let evidenceGeneration = 0;
let cleanupGraph;
let activeView = "overview";
let findingId = null;
let caseItemId = null;
let pageOffset = 0;
const pageCursors = [null];
let overviewCounts;
let overviewError;
let renderedMetadataRevision;
let renderedFindingsCount;
let renderedFindingReviews;
let renderedCaseRevision;
let coverage;
let coverageTime;
let coverageError;
let coverageLoading = false;
let cancellationRequested = false;
let renderedOperation;
let inventoryFilter = "";
let todoStatus = "";
let recordFilter = { q: "", source: null, group: null, timeline: false, day: "" };

function element(tag, className = "", ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const child of children.flat()) {
    if (child != null) node.append(child instanceof Node ? child : String(child));
  }
  return node;
}

function button(label, action, className = "quiet-button") {
  const node = element("button", className, label);
  node.type = "button";
  node.addEventListener("click", action);
  return node;
}

function link(label, view) {
  const node = element("a", "", label);
  node.href = "#" + view;
  return node;
}

function resetPagination() {
  pageOffset = 0;
  pageCursors.length = 1;
}

function blank(value) {
  return value == null || value === "" ? "—" : String(value);
}

function count(value) {
  if (value == null) return "—";
  const parsed = Number(value);
  return Number.isFinite(parsed) ? number.format(parsed) : "—";
}

function list(value) {
  return Array.isArray(value) ? value : [];
}

function label(value) {
  return blank(value).replaceAll("_", " ").replace(/^./u, (first) => first.toUpperCase());
}

function pill(value) {
  const key = String(value ?? "").toLowerCase().replaceAll(" ", "_");
  const palette = {
    benign: "good", done: "good", complete: "good", verified: "good", verified_indexed: "good", verified_prefix: "good", completed: "good",
    suspicious: "danger", missing: "danger", changed: "danger", revoked: "danger", unavailable: "danger",
    dismissed: "danger", failed: "danger",
    undetermined: "warning", in_progress: "warning", blocked: "warning", outcome_unknown: "warning",
    unreviewed: "warning", unindexed: "warning", stale: "warning", reviewed: "good", indexed: "good", active: "good",
  };
  const text = key === "verified_indexed" ? "Verified indexed revision" : label(value);
  return element("span", "pill " + (palette[key] || ""), text);
}

function panel(title, body, view, flush = false) {
  const heading = element("header", "panel-header", element("h2", "", title));
  if (view) heading.append(link("View all", view));
  return element("section", "panel", heading, element("div", "panel-body" + (flush ? " flush" : ""), body));
}

function empty(message, isError = false) {
  return element("p", "empty" + (isError ? " error" : ""), message);
}

function table(columns, rows, render, emptyText) {
  if (!rows.length) return empty(emptyText);
  const header = element("tr", "", columns.map(([name, style]) => {
    const th = element("th", style, name);
    th.scope = "col";
    return th;
  }));
  const body = element("tbody", "", rows.map((row) => element("tr", "", render(row).map(
    (cell, index) => element("td", columns[index][1], cell),
  ))));
  return element("div", "table-wrap", element("table", "", element("thead", "", header), body));
}

function evidenceButtons(ids) {
  return list(ids).map((id) => button("Record " + id, () => showEvidence(id)));
}

function description(label, value) {
  const details = element("details", "", element("summary", "", label));
  details.append(element("pre", "", typeof value === "string" ? value : JSON.stringify(value, null, 2)));
  return details;
}

function connect(status, message) {
  const target = document.querySelector("#connection");
  target.className = "connection " + status;
  target.lastElementChild.textContent = message;
}

async function cancelScan() {
  const operation = snapshot.core_operation?.operation_id;
  cancellationRequested = true;
  cancelButton.disabled = true;
  cancelError.hidden = true;
  try {
    const response = await fetch(operation != null
      ? "/api/operation/" + encodeURIComponent(operation) + "/cancel" : "/api/scan/cancel", {
      method: "POST",
      mode: "same-origin",
      credentials: "omit",
      referrerPolicy: "same-origin",
      headers: { ...accessHeaders, "X-LIA-Action": operation != null ? "cancel-operation" : "cancel-scan" },
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => null);
      throw new Error(detail?.error ?? "Could not request cancellation.");
    }
    connect("busy", operation != null ? "Cancelling operation" : "Cancelling scan");
  } catch (error) {
    cancellationRequested = false;
    cancelError.textContent = error.message;
    cancelError.hidden = false;
  }
  await refreshState();
}

async function fetchJson(path, parameters = {}) {
  const url = new URL(path, location.origin);
  for (const [key, value] of Object.entries(parameters)) {
    if (value != null && value !== "") url.searchParams.set(key, String(value));
  }
  const response = await fetch(url, { headers: accessHeaders, credentials: "omit" });
  if (!response.ok) {
    const failure = await response.json().catch(() => null);
    throw Object.assign(new Error(failure?.error || "Request failed (" + response.status + ")."), {
      code: failure?.code,
    });
  }
  return response.json();
}

function readLogs(resource, params) {
  return fetchJson("/api/logs/" + resource, params);
}

function metadataRevision() {
  return (snapshot.runtime_status ?? "") + "/" + (snapshot.metadata_revision ?? "");
}

function caseListRevision(view) {
  const counts = snapshot.counts ?? {};
  if (view === "reports") return counts.reports ?? 0;
  if (view === "classifications") return `${counts.classifications ?? 0}/${counts.active_classifications ?? 0}`;
  return null;
}

async function refreshState() {
  if (stateRequest) return stateRequest;
  stateRequest = (async () => {
    try {
      const next = await fetchJson("/api/state");
      const body = JSON.stringify(next);
      const changed = lastStateBody !== body || Boolean(stateError);
      if (changed) {
        lastStateBody = body;
        snapshot = next;
        document.querySelector("#workspace-name").textContent = next.workspace || "Workspace";
      }
      stateError = null;
      const operation = next.core_operation;
      if (operation?.operation_id !== renderedOperation || (!operation && next.runtime_status !== "scanning")) {
        cancellationRequested = false;
      }
      renderedOperation = operation?.operation_id;
      cancelButton.hidden = !next.can_cancel_scan && !operation;
      cancelButton.disabled = cancellationRequested || Boolean(operation?.cancellation_requested);
      cancelButton.textContent = operation ? "Cancel operation" : "Cancel scan";
      const status = operation ? ["busy", cancelButton.disabled ? "Cancelling operation" : label(operation.tool)] : {
        scanning: ["busy", cancellationRequested ? "Cancelling scan" : "Scanning"],
        investigating: ["busy", "Investigating"],
        ready: ["ready", "Workspace online"],
        failed: ["offline", "Scan failed"],
        cancelled: ["idle", "Scan cancelled"],
        partial: ["idle", "Partial progress saved"],
      }[next.runtime_status] ?? ["ready", "Workspace online"];
      connect(...status);
      return changed;
    } catch (error) {
      const changed = stateError !== error.message;
      stateError = error.message;
      cancelButton.disabled = true;
      connect("offline", "Workspace unavailable");
      return changed;
    } finally {
      stateRequest = null;
    }
  })();
  return stateRequest;
}

const groupColumns = [
  ["Event pattern"], ["Records", "cell-number"], ["First seen", "cell-nowrap"],
  ["Last seen", "cell-nowrap"], ["Evidence"],
];
function groupTable(groups, complete = true) {
  return table(groupColumns, groups, (group) => {
    const pattern = typeof group.key === "string"
      ? element("code", "", group.key + (group.key_truncated ? "…" : ""))
      : element("span", "hint", "Pattern preview unavailable");
    const id = group.representative_id;
    return [
      [pattern, group.key_sha256
        ? element("div", "hint", timelineLink("Browse group", { group: group.key_sha256 })) : null],
      count(group.count), blank(group.first_seen), blank(group.last_seen),
      id == null ? "—" : button("Record " + id, () => showEvidence(id)),
    ];
  }, complete ? "No event groups are available." : "No groups in the evaluated records.");
}

function timelineLink(name, filter) {
  const node = link(name, "timeline");
  node.addEventListener("click", () => {
    recordFilter = { q: "", source: null, group: null, timeline: false, day: recordFilter.day, ...filter };
    if (activeView === "timeline") {
      resetPagination();
      void render();
    }
  });
  return node;
}

function sourcesTable(sources) {
  return table([["Source"], ["Format"], ["Status"], ["Storage"], ["Records", "cell-number"], [""]], sources, (source) => {
    let storage = "—";
    if (source.materialized === true) {
      storage = pill("Materialized");
    } else if (source.cached_records > 0) {
      storage = pill("Partial (" + count(source.cached_records) + " / " + count(source.records) + ")");
    } else if (source.cached_records === 0 || source.materialized === false) {
      storage = pill("Reference");
    }
    const status = source.archived ? pill("Archived")
      : typeof source.active === "boolean" ? pill(source.active ? "Active" : "Inactive") : "—";
    return [
      [element("div", "item-title", blank(source.path)),
        source.filtered || source.parse_failures
          ? element("div", "hint", count(source.filtered || 0) + " filtered · " + count(source.parse_failures || 0) + " parse failures")
          : null,
        source.sha256 && description("SHA-256", source.sha256)],
      blank(source.format) + (source.compressed ? " / GZIP" : ""),
      status, storage, count(source.records), timelineLink("Browse records", { source: source.id }),
    ];
  }, "No source files have been imported.");
}

function inventoryTable(files) {
  return table([["File"], ["Size (bytes)", "cell-number"], ["Status"], ["Review"], [""]], files, (file) => [
    [element("div", "item-title", blank(file.path)),
      element("div", "hint", "Inventory #" + file.inventory_id),
      file.relocated_to_path && element("div", "hint", "Moved to " + file.relocated_to_path),
      file.sha256 && description("SHA-256", file.sha256)],
    count(file.byte_size),
    pill(file.status || (!file.present ? "Missing" : file.source_id != null ? "Indexed" : "Unindexed")),
    file.review_note != null ? description("Reviewed, no finding", file.review_note)
      : file.historical_review_note != null ? description("Earlier review", file.historical_review_note) : "—",
    file.present && file.source_id != null
      ? timelineLink("Browse records", { source: file.source_id }) : null,
  ], inventoryFilter ? "No inventory files match this path filter." : "No files have been registered in the inventory.");
}

function incompleteNotice(data, title = "Incomplete results") {
  if (data.complete !== false) return null;
  const omitted = data.omitted ?? {};
  const reasons = [];
  if (omitted.truncated_candidates > 0) {
    const singular = omitted.truncated_candidates === 1;
    reasons.push(count(omitted.truncated_candidates)
      + (singular ? " truncated candidate" : " truncated candidates") + " could not be fully evaluated.");
  }
  if (omitted.unparsed_candidates > 0) {
    reasons.push(count(omitted.unparsed_candidates) + (omitted.unparsed_candidates === 1
      ? " candidate without a confirmed parse" : " candidates without a confirmed parse")
      + " could not be evaluated.");
  }
  if (omitted.unavailable_records > 0) {
    reasons.push(count(omitted.unavailable_records) + (omitted.unavailable_records === 1
      ? " unavailable record was omitted." : " unavailable records were omitted."));
  }
  if (omitted.unknown_timestamps > 0) {
    reasons.push(count(omitted.unknown_timestamps) + (omitted.unknown_timestamps === 1
      ? " record had no normalized timestamp." : " records had no normalized timestamp."));
  }
  if (omitted.imprecise_timestamps > 0) {
    reasons.push(count(omitted.imprecise_timestamps) + (omitted.imprecise_timestamps === 1
      ? " record had insufficient timestamp precision." : " records had insufficient timestamp precision."));
  }
  const filtered = data.source_scope?.filtered_records;
  if (filtered > 0) {
    reasons.push(count(filtered) + (filtered === 1 ? " record was" : " records were")
      + " filtered out during indexing.");
  }
  const inventory = data.inventory_scope ?? {};
  for (const [total, singular, plural] of [
    [inventory.unindexed ?? data.unindexed_inventory_files, "file needs indexing", "files need indexing"],
    [inventory.stale, "file needs reindexing", "files need reindexing"],
    [inventory.missing, "file is missing", "files are missing"],
    [inventory.unavailable, "file is unavailable", "files are unavailable"],
    [inventory.archived_excluded, "archived file was excluded", "archived files were excluded"],
  ]) {
    if (total > 0) reasons.push(count(total) + " " + (total === 1 ? singular : plural) + ".");
  }
  return element("aside", "query-notice",
    element("strong", "", title),
    element("p", "", reasons.join(" ") || "The query could not evaluate all records in scope."));
}

function previewNotice(data, resource) {
  const unavailable = data.preview_coverage?.unavailable;
  if (!(unavailable > 0)) return null;
  const noun = resource === "groups" ? "Group label" : "Record preview";
  return element("p", "query-notice", noun + " unavailable for " + count(unavailable)
    + (unavailable === 1 ? " result on this page." : " results on this page."));
}

function messageText(raw, available, truncated, variant) {
  if (available === false || typeof raw !== "string") {
    return element("p", "log-message-status", "Record text unavailable");
  }
  if (!raw) return element("p", "log-message-status", "Empty record");
  return element("pre", variant, raw + (truncated ? "…" : ""));
}

function recordsTable(records, complete = true) {
  return table([
    ["ID", "cell-mono cell-nowrap"], ["Timestamp", "cell-nowrap"], ["Source"], ["Log message"],
  ], records, (record) => [
    button("#" + record.id, () => showEvidence(record.id), "link-button"),
    [blank(record.timestamp ?? record.original_timestamp),
      record.timestamp_microsecond_only ? element("div", "hint", "Microsecond precision")
        : !record.timestamp && record.original_timestamp ? element("div", "hint", "Unnormalized") : null],
    [element("div", "", blank(record.path ?? record.source_id)), element("div", "hint",
      record.start_line ? "Line " + record.start_line : "")],
    messageText(record.raw, record.raw_available, record.raw_truncated, "cell-log"),
  ], complete ? "No records match these filters." : "No matches in the evaluated records.");
}

function recordFilters() {
  const form = element("form", "filter-bar");
  const text = element("input");
  text.type = "search";
  text.placeholder = "Search message text";
  text.maxLength = 128;
  text.value = recordFilter.q;
  const day = element("input");
  day.type = "date";
  day.value = recordFilter.day;
  const order = element("select", "", element("option", "", "Import order"), element("option", "", "Timestamped records"));
  order.options[0].value = "false";
  order.options[1].value = "true";
  order.value = String(recordFilter.timeline);
  const search = element("button", "primary-button", "Search");
  form.append(
    element("label", "", "Message contains", text),
    element("label", "", "UTC day", day),
    element("label", "", "Show", order),
    search,
  );
  if (recordFilter.source != null) {
    form.append(button("Clear source #" + recordFilter.source, () => {
      recordFilter.source = null;
      resetPagination();
      void render();
    }));
  }
  if (recordFilter.group) {
    form.append(button("Clear group filter", () => {
      recordFilter.group = null;
      resetPagination();
      void render();
    }));
  }
  if (recordFilter.day) {
    form.append(button("Clear UTC day", () => {
      recordFilter.day = "";
      resetPagination();
      void render();
    }));
  }
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    recordFilter.q = text.value;
    recordFilter.day = day.value;
    recordFilter.timeline = order.value === "true";
    resetPagination();
    void render();
  });
  return form;
}

function inventoryFilters() {
  const input = element("input");
  input.type = "search";
  input.maxLength = 128;
  input.value = inventoryFilter;
  const form = element("form", "filter-bar",
    element("label", "", "Path contains", input), element("button", "primary-button", "Filter"));
  if (inventoryFilter) {
    form.append(button("Clear path filter", () => {
      inventoryFilter = "";
      resetPagination();
      void render();
    }));
  }
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    inventoryFilter = input.value;
    resetPagination();
    void render();
  });
  return form;
}

function pager(size, data, nextCursor = null) {
  const previous = button("Previous", () => {
    pageOffset = Math.max(0, pageOffset - pageSize);
    void render();
  });
  previous.disabled = pageOffset === 0;
  const nextOffset = nextCursor != null ? pageOffset + pageSize : data.next_offset ?? pageOffset + pageSize;
  const next = button("Next", () => {
    pageOffset = nextOffset;
    pageCursors[Math.floor(pageOffset / pageSize)] = nextCursor;
    void render();
  });
  next.disabled = !data.truncated || (nextCursor == null && nextOffset >= 1_000_000);
  const range = size ? count(pageOffset + 1) + "–" + count(pageOffset + size) : "0 results";
  return element("div", "pager", element("span", "hint", range), previous, next);
}

function listPanel(items, renderItem, emptyText) {
  return items.length
    ? element("ul", "item-list", items.map((item) => element("li", "", renderItem(item))))
    : empty(emptyText);
}

function todos(items, selected = false) {
  return listPanel(items, (todo) => [
    element("div", "item-title", selected ? todo.title : link(todo.title, "todos/" + todo.id)),
    element("div", "item-meta", pill(todo.status), selected && todo.provenance ? pill(todo.provenance) : null, todo.updated_at),
    selected && todo.description ? element("p", "item-body", todo.description) : null,
    selected && todo.completion_reason ? element("p", "item-body", todo.completion_reason) : null,
    selected && todo.finding_id ? link("Finding #" + todo.finding_id, "findings/" + todo.finding_id) : null,
  ], todoStatus ? "No tasks match this status." : "No tasks have been recorded.");
}

function todoFilters() {
  const select = element("select", "", [
    ["", "All tasks"], ["open", "Open"], ["pending", "Pending"], ["in_progress", "In progress"],
    ["completed", "Completed"], ["skipped", "Skipped"],
  ].map(([value, text]) => Object.assign(element("option", "", text), { value })));
  select.value = todoStatus;
  select.addEventListener("change", () => {
    todoStatus = select.value;
    resetPagination();
    void render();
  });
  return element("div", "filter-bar", element("label", "", "Status ", select));
}

function todoHistory(items) {
  return listPanel(items, ({ arguments: change, started_at: at }) => [
    element("div", "item-meta", pill(change.previous_status), "→", pill(change.status), at),
    change.reason ? element("p", "item-body", change.reason) : null,
    !change.reason && change.previous_reason ? description("Previous reason", change.previous_reason) : null,
  ], "No status changes have been recorded.");
}

function findings(items, selected = null) {
  return listPanel(items, (finding) => [
    element("div", "item-title", selected ? finding.title : link(finding.title, "findings/" + finding.id)),
    element("div", "item-meta", pill(finding.kind), finding.provenance && pill(finding.provenance),
      finding.review_status && pill(finding.review_status), finding.created_at),
    element("p", "item-body", finding.body),
    element("div", "item-tag-row", evidenceButtons(finding.evidence)),
  ], selected ? "Finding #" + selected + " is unavailable." : "No findings have been recorded.");
}

function classifications(items) {
  return listPanel(items, (decision) => [
    element("div", "item-meta", pill(decision.status), decision.revoked_at && pill("Revoked"), decision.created_at),
    element("p", "item-body", decision.reason),
    element("p", "item-meta", count(decision.count) + " records · Through batch " + blank(decision.max_batch_id) + " · " + blank(decision.actor)),
    decision.scope && description("View selection", decision.scope),
    decision.revoked_at && element("p", "item-meta", "Revoked " + decision.revoked_at + " · " + blank(decision.revoked_by)),
    element("div", "item-tag-row", evidenceButtons(decision.evidence)),
  ], "No classification decisions have been recorded.");
}

function activity(items, compact = false) {
  return listPanel(items, (entry) => {
    const operation = entry.operation;
    const active = operation?.id === snapshot.core_operation?.operation_id;
    const status = operation?.status === "uncertain" || (operation?.status === "in_progress" && !active)
      ? "outcome_unknown" : operation?.status;
    const elapsed = (operation && !operation.finished_at) || entry.duration_ms == null
      ? null : count(entry.duration_ms) + " ms";
    return [
      element("div", "item-title", blank(entry.tool)),
      element("div", "item-meta", status ? pill(status) : null, entry.started_at, elapsed,
        entry.result_count == null ? null : count(entry.result_count) + " results",
        entry.truncated ? pill("Truncated") : null, entry.error && !status ? pill("Error") : null),
      entry.error ? element("p", "item-body", entry.error) : null,
      !compact && entry.arguments ? description("View arguments", entry.arguments) : null,
      !compact ? element("div", "item-tag-row", evidenceButtons(entry.references)) : null,
    ];
  }, "No activity has been recorded.");
}

function reportLine(line, start, citations) {
  const content = [];
  for (const citation of citations) {
    const label = (citation.kind === "evidence" ? "[E" : "[F") + citation.id + "]";
    if (citation.start < start || !line.startsWith(label, citation.start)) continue;
    content.push(line.slice(start, citation.start));
    const target = citation.kind === "evidence"
      ? button(label, () => void showEvidence(citation.id), "link-button")
      : link(label, "findings/" + citation.id);
    target.setAttribute("aria-label", `${label} ${citation.kind === "evidence" ? "Open evidence" : "Open finding"}`);
    content.push(target);
    start = citation.start + label.length;
  }
  content.push(line.slice(start));
  return content;
}

function reportView(markdown, citations) {
  const article = element("article", "report-content");
  const byLine = new Map();
  for (const citation of list(citations)) {
    if (!byLine.has(citation.line)) byLine.set(citation.line, []);
    byLine.get(citation.line).push(citation);
  }
  let code = null;
  let fence = null;
  let bullets = null;
  for (const [lineNumber, line] of String(markdown ?? "").split("\n").entries()) {
    const marker = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
    if (code) {
      if (marker && marker[1][0] === fence[0] && marker[1].length >= fence.length && !marker[2].trim()) {
        article.append(element("pre", "", code.join("\n")));
        code = null;
      } else code.push(line);
      continue;
    }
    if (marker && (marker[1][0] === "~" || !marker[2].includes("`"))) {
      fence = marker[1];
      code = [];
      bullets = null;
      continue;
    }
    const refs = byLine.get(lineNumber) ?? [];
    const heading = /^(#{1,6})[ \t]+/.exec(line);
    if (heading) {
      article.append(element("h" + Math.min(6, heading[1].length + 1), "", reportLine(line, heading[0].length, refs)));
      bullets = null;
    } else if (/^[-*]\s/.test(line)) {
      if (!bullets) {
        bullets = element("ul");
        article.append(bullets);
      }
      bullets.append(element("li", "", reportLine(line, 2, refs)));
    } else {
      if (line.trim()) article.append(element("p", "", reportLine(line, 0, refs)));
      bullets = null;
    }
  }
  if (code) article.append(element("pre", "", code.join("\n")));
  return article;
}

function reports(items) {
  return listPanel(items, (report) => [
    element("div", "item-title", link(report.title, "reports/" + report.id)),
    element("div", "item-meta", report.created_at),
  ], "No reports have been saved.");
}

async function caseView(view, id) {
  const before = pageCursors[Math.floor(pageOffset / pageSize)];
  const params = { limit: pageSize, before };
  if (view === "reports" && id != null) {
    const report = await fetchJson("/api/case/reports", { id });
    return panel(report.title, [element("p", "item-meta", report.created_at), reportView(report.markdown, report.citations)], "reports");
  }
  if (view === "todos" && id != null) {
    const [task, history] = await Promise.all([
      fetchJson("/api/case/todos", { id }),
      fetchJson("/api/case/todo-history", { ...params, id }),
    ]);
    const entries = list(history.items);
    return element("div", "overview-grid",
      panel("Task #" + id, todos(list(task.items), true), "todos", true),
      panel("Status history", [todoHistory(entries), pager(entries.length, history, history.next_before)], null, true));
  }
  const tasks = view === "todos";
  const data = await fetchJson("/api/case/" + view, { ...params, status: tasks ? todoStatus : null });
  const entries = list(data.items);
  const title = { todos: "Investigation tasks", reports: "Saved reports", activity: "Operations",
    classifications: "Classification decisions" }[view];
  const renderItems = { todos, reports, activity, classifications }[view];
  return panel(title, [
    tasks ? todoFilters() : null,
    renderItems(entries),
    pager(entries.length, data, data.next_before),
  ], null, true);
}

function overviewMetrics() {
  const counts = snapshot.counts || {};
  return element("div", "metrics", [
    ["Imported records", overviewCounts?.records],
    ["Source files", overviewCounts?.sources],
    ["Recorded findings", counts.findings],
    ["Active classifications", counts.active_classifications],
  ].map(([name, total]) => element("div", "metric",
    element("span", "metric-label", name),
    element("strong", "metric-value", count(total)),
  )));
}

function inventoryPanel(stats) {
  const values = [
    ["Registered files", stats.files],
    ["Present at last check", stats.present],
    ["Indexed", stats.indexed],
    ["Unindexed", stats.unindexed],
    ["Read end to end", stats.fully_read],
  ];
  if (stats.review_scope) values.push(["Reviewed, no finding", stats.reviewed_no_finding]);
  const totals = element("dl", "inventory-stats", values.map(([name, total]) =>
    element("div", "", element("dt", "", name), element("dd", "", count(total)))
  ));
  const section = panel("Source inventory", totals, "inventory");
  section.classList.add("wide");
  return section;
}

async function calculateCoverage() {
  coverageLoading = true;
  coverageError = null;
  updateOverview();
  try {
    const result = await readLogs("coverage");
    if (!result.available) {
      coverageError = result.reason || "Coverage is unavailable for this workspace.";
      return;
    }
    coverage = result;
    coverageTime = new Date();
  } catch (error) {
    coverageError = error.message;
  } finally {
    coverageLoading = false;
    if (activeView === "overview") updateOverview();
  }
}

function coveragePanel() {
  const control = button(coverageLoading ? "Calculating…" : "Calculate coverage", () => void calculateCoverage());
  control.disabled = coverageLoading || refreshButton.disabled;
  let body;
  if (coverage) {
    const progress = element("progress", "coverage-progress");
    progress.setAttribute("aria-label", "Reviewed records");
    progress.max = Math.max(Number(coverage.records), 1);
    progress.value = Number(coverage.reviewed);
    const distribution = element("div", "coverage-distribution", [
      ["Benign", coverage.benign], ["Suspicious", coverage.suspicious],
      ["Undetermined", coverage.undetermined], ["Unreviewed", coverage.unreviewed],
    ].map(([name, total]) => element("div", "", pill(name), element("strong", "", count(total)))));
    body = element("div", "coverage-body",
      element("div", "coverage-header",
        element("strong", "", count(coverage.reviewed) + " of " + count(coverage.records) + " indexed records reviewed"), control),
      incompleteNotice(coverage, "Incomplete source coverage"),
      progress, distribution,
      element("p", "hint", "Calculated " + coverageTime.toLocaleString()),
    );
  } else {
    body = element("div", "coverage-header",
      element("p", "hint", "Measure the distinct records covered by current classifications."), control);
  }
  return panel("Classification coverage", [body, coverageError ? empty(coverageError, true) : null]);
}

function updateOverview() {
  const openGroups = link("Open event groups", "groups");
  openGroups.className = "quiet-button";
  const groupPanel = panel("Event groups", element("div", "coverage-header",
    element("p", "hint", "Explore recurring patterns and representative records."), openGroups));
  const open = list(snapshot.open_todos);
  const history = panel("Recent activity", activity(list(snapshot.activity).slice(0, 4), true), "activity", true);
  history.classList.add("wide");
  const coverage = coveragePanel();
  coverage.classList.add("wide");
  content.replaceChildren(overviewMetrics(), element("div", "overview-grid", groupPanel,
    panel("Open tasks", open.length ? todos(open) : empty("No open tasks."), "todos", true),
    overviewCounts?.inventory ? inventoryPanel(overviewCounts.inventory) : null, coverage, history));
  if (overviewError) content.prepend(element("p", "empty error state-message", overviewError));
  if (stateError) content.prepend(element("p", "empty error state-message", stateError));
}

async function render(background = false) {
  const token = ++generation;
  cleanupGraph?.();
  cleanupGraph = null;
  refreshButton.disabled = true;
  try {
    if (activeView === "overview") {
      if (!background) {
        overviewError = null;
        updateOverview();
        await refreshState();
        if (token !== generation) return;
      }
      const revision = metadataRevision();
      const logs = await readLogs("overview");
      if (token !== generation) return;
      overviewCounts = logs;
      overviewError = null;
      renderedMetadataRevision = revision;
      return;
    }
    if (activeView === "graph") {
      content.replaceChildren(empty("Loading relationships…"));
      const graph = await fetchJson("/api/case/graph");
      if (token !== generation) return;
      const target = element("div");
      content.replaceChildren(target);
      cleanupGraph = renderGraph(target, graph, { showEvidence });
      return;
    }
    if (["todos", "reports", "activity", "classifications"].includes(activeView)) {
      if (!background) content.replaceChildren(empty("Loading…"));
      const revision = caseListRevision(activeView);
      const section = await caseView(activeView, caseItemId);
      if (token === generation) {
        content.replaceChildren(section);
        renderedCaseRevision = revision;
      }
      return;
    }
    if (["inventory", "sources", "groups", "timeline", "findings"].includes(activeView)) {
      const current = activeView;
      const selectedFinding = current === "findings" ? findingId : null;
      const filters = current === "timeline" ? recordFilters()
        : current === "inventory" ? inventoryFilters()
        : selectedFinding ? element("div", "filter-bar", link("All findings", "findings")) : null;
      const title = {
        inventory: "Discovered files", sources: "Indexed files", groups: "Patterns", timeline: "Log records",
        findings: selectedFinding ? "Finding #" + selectedFinding : "Saved findings",
      }[current];
      const body = element("div", "", filters, empty("Loading…"));
      const section = panel(title, body, null, true);
      const filterButtons = filters?.querySelectorAll("button") ?? [];
      for (const control of filterButtons) control.disabled = true;
      if (!background) content.replaceChildren(section);
      try {
        const revision = metadataRevision();
        const findingsCount = snapshot.counts?.findings;
        const findingReviews = snapshot.counts?.finding_reviews;
        const resource = current === "timeline" ? "records" : current;
        const params = { offset: pageOffset, limit: pageSize };
        const cursor = pageCursors[Math.floor(pageOffset / pageSize)];
        if (current === "timeline") {
          Object.assign(params, recordFilter);
          if (cursor != null) {
            delete params.offset;
            params.after_id = cursor;
          }
        }
        if (current === "findings" && selectedFinding == null && cursor != null) {
          delete params.offset;
          params.before = cursor;
        }
        if (current === "inventory") params.q = inventoryFilter;
        const data = current === "findings"
          ? await fetchJson("/api/findings", { ...params, id: selectedFinding })
          : await readLogs(resource, params);
        if (token !== generation || (background && selectedFinding && drawer.open)) return;
        const items = list(data.items);
        const output = {
          inventory: inventoryTable,
          sources: sourcesTable,
          groups: (rows) => groupTable(rows, data.complete),
          timeline: (rows) => recordsTable(rows, data.complete),
          findings: (rows) => findings(rows, selectedFinding),
        }[current](items);
        const nextCursor = current === "timeline" ? data.next_after_id
          : current === "findings" ? data.next_before : null;
        body.replaceChildren(element("div", "", filters, incompleteNotice(data), previewNotice(data, current), output,
          selectedFinding ? null : pager(items.length, data, nextCursor)));
        if (background) {
          const focused = selectedFinding && content.contains(document.activeElement)
            ? document.activeElement : null;
          content.replaceChildren(section);
          if (focused) {
            const replacement = Array.from(section.querySelectorAll("a,button")).find((control) =>
              control.tagName === focused.tagName && control.textContent === focused.textContent
            );
            replacement?.focus({ preventScroll: true });
          }
        }
        if (metadataViews.has(current)) renderedMetadataRevision = revision;
        if (current === "findings") {
          renderedFindingsCount = findingsCount;
          renderedFindingReviews = findingReviews;
        }
      } catch (error) {
        if (token === generation && !background) {
          body.replaceChildren(filters || document.createDocumentFragment(), empty(error.message, true));
        }
      } finally {
        for (const control of filterButtons) control.disabled = false;
      }
    }
  } catch (error) {
    if (token === generation && !background) {
      if (activeView === "overview") overviewError = error.message;
      else content.replaceChildren(empty(error.message, true));
    }
  } finally {
    if (token === generation) {
      refreshButton.disabled = false;
      if (activeView === "overview") updateOverview();
    }
  }
}

async function showEvidence(id, offset = 0, previousOffsets = [], snapshotToken = null) {
  const token = ++evidenceGeneration;
  const moving = drawer.open;
  if (!drawer.open) drawer.showModal();
  drawerContent.replaceChildren(empty("Loading source evidence…"));
  try {
    const data = await readLogs("evidence", { id, offset, snapshot: snapshotToken });
    if (token !== evidenceGeneration || !drawer.open) return;
    const pageSnapshot = data.snapshot ?? null;
    if (snapshotToken && pageSnapshot !== snapshotToken) {
      throw Object.assign(new Error("This evidence snapshot is no longer available."), {
        code: "evidence_snapshot_expired",
      });
    }
    const statusLabel = pageSnapshot ? "Source status at capture" : "Source status";
    const rows = [
      ["Record", data.id ?? id], ["Source", data.path], ["Start line", data.start_line],
      ["End line", data.end_line], ["Byte offset", data.byte_offset], ["Byte length", data.byte_length],
      ["Position space", data.offset_space], ["SHA-256", data.sha256], [statusLabel, data.status],
    ];
    if (pageSnapshot) {
      rows.push(["Evidence snapshot", data.verified_at
        ? "Verified " + data.verified_at + " · Shared across pages"
        : "Captured text · Shared across pages"]);
    } else if (data.verified_at) {
      rows.push(["Verified at", data.verified_at]);
    }
    if (data.status === "verified_indexed") {
      rows.push(["Expected current SHA-256", data.current_sha256], ["Verified file size", data.verified_byte_size]);
    }
    if (data.status === "verified_prefix") {
      rows.push(["Verified prefix size", data.verified_byte_size]);
    }
    const meta = element("dl", "evidence-meta");
    for (const [name, value] of rows) {
      if (value == null) continue;
      meta.append(element("dt", "", name), element("dd", "", name === statusLabel ? pill(value) : value));
    }
    const notice = data.original_record_truncated
      ? element("p", "query-notice", "The original record exceeded the import capture limit.")
      : null;
    const start = data.offset ?? offset;
    const readable = data.payload_available !== false && typeof data.raw === "string";
    const next = readable && Number.isSafeInteger(data.next_offset) && data.next_offset > start
      ? data.next_offset : null;
    let controls;
    let focusTarget;
    if (previousOffsets.length || next != null) {
      const previous = button("Previous excerpt", () => void showEvidence(
        id, previousOffsets.at(-1), previousOffsets.slice(0, -1), pageSnapshot,
      ));
      previous.disabled = previousOffsets.length === 0;
      const forward = button("Next excerpt", () => void showEvidence(id, next, previousOffsets.concat(start), pageSnapshot));
      forward.disabled = next == null;
      const end = readable ? next ?? start + Array.from(data.raw).length : start;
      const position = end > start ? element("span", "hint", "Characters " + count(start + 1) + "–" + count(end)) : null;
      if (position) position.tabIndex = -1;
      focusTarget = position ?? previous;
      controls = element("div", "pager", position, previous, forward);
    }
    drawerContent.replaceChildren(...[
      meta, notice, controls, messageText(data.raw, data.payload_available, false, "log-full"),
    ].filter(Boolean));
    drawer.scrollTop = 0;
    if (moving) focusTarget?.focus({ preventScroll: true });
  } catch (error) {
    if (token !== evidenceGeneration || !drawer.open) return;
    const action = error.code === "evidence_snapshot_expired"
      ? button("Verify source again", () => void showEvidence(id))
      : button("Retry", () => void showEvidence(id, offset, previousOffsets, snapshotToken));
    drawerContent.replaceChildren(empty(error.message, true), action);
    action.focus();
  }
}

function navigate() {
  readDashboardAccess();
  const route = location.hash.slice(1);
  if (route === "main") return;
  findingId = /^findings\/([1-9]\d*)$/.exec(route)?.[1] ?? null;
  const item = /^(todos|reports)\/([1-9]\d*)$/.exec(route);
  caseItemId = item?.[2] ?? null;
  activeView = findingId ? "findings" : item?.[1] ?? (Object.hasOwn(views, route) ? route : "overview");
  resetPagination();
  renderedMetadataRevision = undefined;
  renderedFindingsCount = undefined;
  renderedFindingReviews = undefined;
  renderedCaseRevision = undefined;
  const [title, subtitle] = views[activeView];
  document.querySelector("#title").textContent = title;
  document.querySelector("#breadcrumb").textContent = title;
  document.querySelector("#subtitle").textContent = subtitle;
  document.title = title + " · LIA";
  for (const anchor of document.querySelectorAll("#navigation a")) {
    if (anchor.hash === "#" + activeView) anchor.setAttribute("aria-current", "page");
    else anchor.removeAttribute("aria-current");
  }
  void render();
}

window.addEventListener("hashchange", navigate);
refreshButton.addEventListener("click", () => void render());
cancelButton.addEventListener("click", () => void cancelScan());
navigate();
void refreshState();

window.setInterval(async () => {
  if (document.hidden) return;
  const token = generation;
  const changed = await refreshState();
  if (token !== generation || refreshButton.disabled || drawer.open) return;
  const readingDetails = content.contains(document.activeElement) || content.querySelector("details[open]");
  const metadataChanged = metadataViews.has(activeView) && metadataRevision() !== renderedMetadataRevision;
  const newFindings = findingId == null && pageOffset === 0 && snapshot.counts?.findings !== renderedFindingsCount;
  const findingReviewsChanged = snapshot.counts?.finding_reviews !== renderedFindingReviews;
  const findingsChanged = activeView === "findings"
    && (newFindings || findingReviewsChanged) && (!readingDetails || findingId != null);
  if (((metadataChanged && !readingDetails) || findingsChanged) && !stateError && !coverageLoading) {
    void render(true);
    return;
  }
  if (changed && activeView === "overview") updateOverview();
  const revision = caseListRevision(activeView);
  const listChanged = revision == null ? changed : revision !== renderedCaseRevision;
  if (["todos", "reports", "activity", "classifications"].includes(activeView)
    && caseItemId == null && pageOffset === 0 && !readingDetails && listChanged && !stateError) {
    void render(true);
  }
}, 4000);
