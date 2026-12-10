import { renderGraph } from "./graph.js";
import { filesView } from "./files.js";
import { createTimeline } from "./timeline.js";
import { renderActivity, renderActivityDetails } from "./activity.js";
import { groupsView } from "./groups.js";

const views = {
  overview: "Overview", timeline: "Timeline", files: "Files", groups: "Groups",
  findings: "Findings", graph: "Graph", classifications: "Classifications", todos: "Tasks",
  activity: "Activity", reports: "Reports",
};

const content = document.querySelector("#content");
const refreshButton = document.querySelector("#refresh");
const cancelButton = document.querySelector("#cancel-scan");
const stopButton = document.querySelector("#stop-view");
const cancelError = document.querySelector("#cancel-error");
const drawer = document.querySelector("#evidence");
const drawerTitle = document.querySelector("#drawer-title");
const drawerContent = document.querySelector("#evidence-content");
const number = new Intl.NumberFormat();
const pageSize = 40;
const metadataViews = new Set(["overview", "files"]);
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
let overviewVolume;
let volumeError;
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
let stoppingView = false;
let todoStatus = "";
let activityActor = "investigation";
let filesPane;
let groupsPane;
const sourceLabels = new Map();
let logQueue = Promise.resolve();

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
    stale: "warning",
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

function savedQueryButton(id, className) {
  const label = `[Q${id}]`;
  const target = button(label, () => void showSavedQuery(id), className);
  target.setAttribute("aria-label", `${label} Open saved query`);
  return target;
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

async function stopView() {
  if (stoppingView) return;
  stoppingView = true;
  stopButton.disabled = true;
  cancelError.hidden = true;
  try {
    const response = await fetch("/api/dashboard/stop", {
      method: "POST", mode: "same-origin", credentials: "omit",
      headers: { ...accessHeaders, "X-LIA-Action": "stop-view" },
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => null);
      throw new Error(detail?.error ?? "Could not stop this view.");
    }
    refreshButton.disabled = true;
    stopButton.hidden = true;
    connect("idle", "Server stopped");
  } catch (error) {
    stoppingView = false;
    stopButton.disabled = false;
    cancelError.textContent = error.message;
    cancelError.hidden = false;
  }
}

async function fetchJson(path, parameters = {}, { signal } = {}) {
  const url = new URL(path, location.origin);
  for (const [key, value] of Object.entries(parameters)) {
    if (value != null && value !== "") url.searchParams.set(key, String(value));
  }
  const response = await fetch(url, { headers: accessHeaders, credentials: "omit", signal });
  if (!response.ok) {
    const failure = await response.json().catch(() => null);
    throw Object.assign(new Error(failure?.error || "Request failed (" + response.status + ")."), {
      code: failure?.code,
    });
  }
  return response.json();
}

function readLogs(resource, params, options) {
  const run = async () => {
    const data = await fetchJson("/api/logs/" + resource, params, options);
    if (["records", "files", "sources"].includes(resource)) {
      for (const item of list(data.items)) {
        const source = item.source_id ?? (resource === "sources" ? item.id : null);
        const name = item.relative_path ?? item.path?.split(/[/\\]/u).at(-1);
        if (source != null && name) sourceLabels.set(String(source), name);
      }
    }
    return data;
  };
  if (resource === "evidence") return run();
  const next = logQueue.then(run);
  logQueue = next.catch(() => {});
  return next;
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
  if (stoppingView) return false;
  if (stateRequest) return stateRequest;
  stateRequest = (async () => {
    try {
      const next = await fetchJson("/api/state");
      if (stoppingView) return false;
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
      stopButton.hidden = !next.can_stop_view;
      const status = operation ? ["busy", cancelButton.disabled ? "Cancelling operation" : label(operation.tool)] : {
        scanning: ["busy", cancellationRequested ? "Cancelling scan" : "Scanning"],
        investigating: ["busy", "Investigating"],
        ready: ["ready", "Ready"],
        failed: ["offline", "Scan failed"],
        cancelled: ["idle", "Scan cancelled"],
        partial: ["idle", "Partial progress saved"],
      }[next.runtime_status] ?? ["ready", "Connected"];
      connect(...status);
      return changed;
    } catch (error) {
      if (stoppingView) return false;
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
  const sourceLocal = data.time_basis === "source_local";
  const unknownTime = sourceLocal ? omitted.unknown_local_timestamps : omitted.unknown_timestamps;
  if (unknownTime > 0) {
    const clock = sourceLocal ? "source-local" : "normalized";
    reasons.push(count(unknownTime) + (unknownTime === 1
      ? ` record had no ${clock} timestamp.` : ` records had no ${clock} timestamp.`));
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
    element("div", "item-tag-row", evidenceButtons(finding.evidence), list(finding.query_ids).map((id) => savedQueryButton(id))),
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
  const options = {
    compact, activeOperationId: snapshot.core_operation?.operation_id, onEvidence: showEvidence,
    sourceLabel: (id) => sourceLabels.get(String(id)),
  };
  return renderActivity(items, { ...options, onDetails: (entry) => {
    ++evidenceGeneration;
    openDrawer("Activity details", renderActivityDetails(entry, options));
  } });
}

function activityFilters() {
  const select = element("select", "", [
    ["investigation", "Investigation activity"], ["model", "Model"], ["analyst", "Analyst"],
    ["runtime", "Runtime"], ["legacy", "Legacy"], ["all", "All actors"],
  ].map(([value, text]) => Object.assign(element("option", "", text), { value })));
  select.value = activityActor;
  select.addEventListener("change", () => {
    activityActor = select.value;
    resetPagination();
    void render();
  });
  return element("div", "filter-bar", element("label", "", "Actor ", select));
}

function reportLine(line, start, citations) {
  const content = [];
  for (const citation of citations) {
    const prefix = { evidence: "E", finding: "F", query: "Q" }[citation.kind];
    if (!prefix) continue;
    const label = `[${prefix}${citation.id}]`;
    if (citation.start < start || !line.startsWith(label, citation.start)) continue;
    content.push(line.slice(start, citation.start));
    start = citation.start + label.length;
    if (citation.kind === "query") {
      content.push(savedQueryButton(citation.id, "link-button"));
      continue;
    }
    const target = citation.kind === "evidence"
      ? button(label, () => void showEvidence(citation.id), "link-button")
      : link(label, "findings/" + citation.id);
    target.setAttribute("aria-label", `${label} ${citation.kind === "evidence" ? "Open evidence" : "Open finding"}`);
    content.push(target);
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
    return panel(report.title, [
      element("div", "item-tag-row", element("p", "item-meta", report.created_at),
        report.evidence_available ? button("Evidence details", () => void showReportEvidence(id)) : null),
      reportView(report.markdown, report.citations),
    ], "reports");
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
  const activities = view === "activity";
  const data = await fetchJson("/api/case/" + view, {
    ...params, status: tasks ? todoStatus : null, actor: activities ? activityActor : null,
  });
  const entries = list(data.items);
  const title = { todos: "Investigation tasks", reports: "Saved reports", activity: "Operations",
    classifications: "Classification decisions" }[view];
  const renderItems = { todos, reports, activity, classifications }[view];
  return panel(title, [
    tasks ? todoFilters() : activities ? activityFilters() : null,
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
  return panel("Files", totals, "files");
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

function volumePanel() {
  if (volumeError) return panel("Event volume", empty(volumeError, true), "timeline");
  const bins = list(overviewVolume?.buckets);
  const unknown = overviewVolume?.unknown_timestamps;
  if (!bins.length) return panel("Event volume", element("div", "volume-empty",
    overviewVolume ? "No indexed records with a timestamp." : "Loading event counts…",
    unknown ? element("span", "hint", count(unknown) + " records without timestamps") : null), "timeline");
  const peak = Math.max(1, ...bins.map((bin) => Number(bin.count) || 0));
  const bars = element("div", "volume-bars");
  for (const bin of bins) {
    const amount = Number(bin.count) || 0;
    const node = amount ? button("", () => openTimeline({ from: bin.start, to: bin.end }), "volume-bar")
      : element("span", "volume-bar");
    node.style.setProperty("--volume", `${amount ? Math.max(3, 100 * amount / peak) : 0}%`);
    node.title = `${bin.start} · ${count(amount)} records`;
    node.setAttribute("aria-label", node.title);
    bars.append(element("div", "volume-slot", node));
  }
  const since = (value) => String(value ?? "").slice(0, 16).replace("T", " ");
  return panel("Event volume", element("div", "volume-chart", bars,
    element("div", "volume-axis", element("span", "", since(bins[0].start)),
      element("span", "", unknown ? `${count(unknown)} undated · UTC` : "UTC"),
      element("span", "", since(bins.at(-1).end)))), "timeline");
}

function updateOverview() {
  const open = list(snapshot.open_todos);
  const history = panel("Recent activity", activity(list(snapshot.activity).slice(0, 4), true), "activity", true);
  content.replaceChildren(volumePanel(), overviewMetrics(), element("div", "overview-grid",
    overviewCounts?.inventory ? inventoryPanel(overviewCounts.inventory) : null,
    coveragePanel(),
    panel("Open tasks", open.length ? todos(open) : empty("No open tasks."), "todos", true),
    history));
  if (overviewError) content.prepend(element("p", "empty error state-message", overviewError));
  if (stateError) content.prepend(element("p", "empty error state-message", stateError));
}

async function render(background = false) {
  if (stoppingView) return;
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
      try {
        const volume = await readLogs("timeline", { interval: "hour" });
        if (token !== generation) return;
        overviewVolume = volume;
        volumeError = null;
      } catch (error) {
        if (token === generation && !overviewVolume) volumeError = error.message;
      }
      return;
    }
    if (activeView === "timeline") {
      if (!content.contains(timeline.element)) content.replaceChildren(timeline.element);
      await timeline.refresh();
      return;
    }
    if (activeView === "files" || activeView === "groups") {
      const view = activeView;
      const existing = view === "files" ? filesPane : groupsPane;
      const pane = existing ?? (view === "files" ? filesView : groupsView)({ readLogs, openTimeline });
      if (view === "files") filesPane = pane;
      else groupsPane = pane;
      if (!content.contains(pane)) content.replaceChildren(pane);
      if (existing) pane.dispatchEvent(new Event("lia-refresh"));
      renderedMetadataRevision = metadataRevision();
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
    if (activeView === "findings") {
      const selected = findingId;
      const filters = selected ? element("div", "filter-bar", link("All findings", "findings")) : null;
      const body = element("div", "", filters, empty("Loading…"));
      const section = panel(selected ? "Finding #" + selected : "Saved findings", body, null, true);
      if (!background) content.replaceChildren(section);
      const findingsCount = snapshot.counts?.findings;
      const reviews = snapshot.counts?.finding_reviews;
      const cursor = selected == null ? pageCursors[Math.floor(pageOffset / pageSize)] : null;
      const data = await fetchJson("/api/findings", {
        id: selected, before: cursor, offset: cursor == null ? pageOffset : null, limit: pageSize,
      });
      if (token !== generation || (background && selected && drawer.open)) return;
      const items = list(data.items);
      body.replaceChildren(element("div", "", filters, findings(items, selected),
        selected ? null : pager(items.length, data, data.next_before)));
      if (background) {
        const focused = selected && content.contains(document.activeElement) ? document.activeElement : null;
        content.replaceChildren(section);
        if (focused) {
          Array.from(section.querySelectorAll("a,button")).find((control) =>
            control.tagName === focused.tagName && control.textContent === focused.textContent
          )?.focus({ preventScroll: true });
        }
      }
      renderedFindingsCount = findingsCount;
      renderedFindingReviews = reviews;
    }
  } catch (error) {
    if (token === generation && !background) {
      if (activeView === "overview") overviewError = error.message;
      else content.replaceChildren(empty(error.message, true));
    }
  } finally {
    if (token === generation) {
      refreshButton.disabled = stoppingView;
      if (activeView === "overview") updateOverview();
    }
  }
}

function openDrawer(title, body) {
  drawerTitle.textContent = title;
  drawerContent.replaceChildren(body);
  if (!drawer.open) {
    if (matchMedia("(min-width: 1024px)").matches) drawer.show();
    else drawer.showModal();
    document.body.classList.add("drawer-open");
  }
  drawer.scrollTop = 0;
}

async function showReportEvidence(id) {
  const token = ++evidenceGeneration;
  const title = `Report #${id} evidence`;
  openDrawer(title, empty("Loading evidence details…"));
  try {
    const receipt = await fetchJson("/api/case/report-evidence", { id });
    if (token !== evidenceGeneration || !drawer.open) return;
    const details = receipt == null ? empty("This report has no evidence receipt.")
      : element("pre", "log-full", JSON.stringify(receipt, null, 2));
    openDrawer(title, details);
  } catch (error) {
    if (token !== evidenceGeneration || !drawer.open) return;
    const retry = button("Retry", () => void showReportEvidence(id));
    drawerContent.replaceChildren(empty(error.message, true), retry);
    retry.focus();
  }
}

async function showSavedQuery(id) {
  const token = ++evidenceGeneration;
  const title = `Saved query Q${id}`;
  openDrawer(title, empty("Loading saved query…"));
  try {
    const data = await fetchJson("/api/case/saved-queries", { id });
    if (token !== evidenceGeneration || !drawer.open) return;
    const { selector, revision, measurement = {} } = data.payload ?? {};
    const counts = data.kind === "count" ? [
      ["With timestamp", count(measurement.with_timestamp)],
      ["Without timestamp", count(measurement.without_timestamp)],
    ] : [];
    const resultLabel = { query: "Selected records", count: "Matching records", group: "Captured groups" }[data.kind];
    const meta = element("dl", "evidence-meta", [
      ["Captured", data.captured_at],
      [resultLabel ?? "Results", count(data.result_count)],
      ...counts,
    ].flatMap(([name, value]) => [element("dt", "", name), element("dd", "", value)]));
    // The result is a capture. Opening an E citation checks its original separately.
    const scope = element("p", "item-meta", "Historical measurement. Open a record to verify its original evidence.");
    const partialPage = measurement.truncated || measurement.more_uncaptured_buckets
      ? element("p", "query-notice", "The saved result covers a page of matches.") : null;
    const incomplete = incompleteNotice({ ...measurement, complete: data.complete }, "Incomplete at capture");
    const items = list(measurement.items);
    const matches = data.kind === "query" && items.length > 0
      ? element("div", "item-tag-row", evidenceButtons(items.map((item) => item.id))) : null;
    const buckets = items.map((item, index) => ({ ...item, rank: (measurement.start_offset ?? 0) + index + 1 }));
    const groups = data.kind === "group" && items.length > 0
      ? table([["Rank", "cell-number"], ["Count", "cell-number"], ["Representative", ""]], buckets,
        (item) => [count(item.rank), count(item.count), item.representative_id != null
          ? evidenceButtons([item.representative_id]) : "—"], "No captured groups.") : null;
    const details = description("Saved selector and coverage", {
      selector, revision,
      bucket_scope: measurement.bucket_scope,
      omitted: measurement.omitted,
      inventory_scope: measurement.inventory_scope,
      source_scope: measurement.source_scope,
    });
    openDrawer(title, element("div", "", meta, scope, partialPage, incomplete, matches, groups, details));
  } catch (error) {
    if (token !== evidenceGeneration || !drawer.open) return;
    const retry = button("Retry", () => void showSavedQuery(id));
    drawerContent.replaceChildren(empty(error.message, true), retry);
    retry.focus();
  }
}

async function showEvidence(id, offset = 0, previousOffsets = [], snapshotToken = null) {
  const token = ++evidenceGeneration;
  const moving = drawer.open;
  openDrawer("Record #" + id, empty("Loading source evidence…"));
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

const timeline = createTimeline({ readLogs, showEvidence, incompleteNotice, previewNotice });

function openTimeline(filters) {
  const within = typeof filters.within === "string" ? JSON.parse(filters.within) : filters.within;
  timeline.setFilters({ ...filters, within });
  if (location.hash === "#timeline") void render();
  else location.hash = "timeline";
}

function navigate() {
  readDashboardAccess();
  const route = location.hash.slice(1);
  if (route === "main") return;
  if (activeView === "timeline") timeline.deactivate();
  if (drawer.open) drawer.close();
  findingId = /^findings\/([1-9]\d*)$/.exec(route)?.[1] ?? null;
  const item = /^(todos|reports)\/([1-9]\d*)$/.exec(route);
  caseItemId = item?.[2] ?? null;
  const view = route === "inventory" || route === "sources" ? "files" : route;
  activeView = findingId ? "findings" : item?.[1] ?? (Object.hasOwn(views, view) ? view : "overview");
  resetPagination();
  renderedMetadataRevision = undefined;
  renderedFindingsCount = undefined;
  renderedFindingReviews = undefined;
  renderedCaseRevision = undefined;
  const title = views[activeView];
  document.querySelector("#title").textContent = title;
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
stopButton.addEventListener("click", () => void stopView());
drawer.addEventListener("close", () => {
  ++evidenceGeneration;
  document.body.classList.remove("drawer-open");
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && drawer.open && !drawer.matches(":modal")) drawer.close();
});
navigate();
void refreshState();

window.setInterval(async () => {
  if (document.hidden || stoppingView) return;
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
