import { icon } from "./icons.js";
import { assetNetwork, renderGraph } from "./graph.js";
import { filesView } from "./files.js";
import { createTimeline, initialClock } from "./timeline.js";
import { renderActivity, renderActivityDetails, renderTraces } from "./activity.js";
import { groupsView } from "./groups.js";

const views = {
  overview: "Case overview", timeline: "Events", files: "Events", groups: "Events",
  findings: "Findings", assets: "Assets", classifications: "Events", todos: "Tasks",
  activity: "Activity", traces: "Activity", reports: "Reports",
};

const content = document.querySelector("#content");
const refreshButton = document.querySelector("#refresh");
const cancelButton = document.querySelector("#cancel-operation");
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
let assetRoute;
let overviewGraph;
let renderedGraphRevision;
let overviewCounts;
let overviewVolume;
let volumeError;
let overviewError;
let renderedMetadataRevision;
let renderedFindingsCount;
let renderedFindingRevision;
let renderedCaseRevision;
let coverage;
let coverageTime;
let coverageError;
let coverageLoading = false;
let cancellationRequestedFor;
let stoppingView = false;
let todoStatus = "";
let activityActor = "investigation";
let filesPane;
let groupsPane;
const sourceLabels = new Map();
let logQueue = Promise.resolve();

for (const target of document.querySelectorAll("[data-icon]")) target.prepend(icon(target.dataset.icon));
document.querySelector("#explore-events").append(icon("arrow", 16));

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

function savedQueryButton(id, className, reportId = null) {
  const label = `[Q${id}]`;
  const target = button(label, () => void showSavedQuery(id, reportId), className);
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

async function cancelOperation() {
  const operation = snapshot.core_operation?.operation_id;
  if (operation == null || cancellationRequestedFor === operation) return;
  cancellationRequestedFor = operation;
  cancelButton.disabled = true;
  cancelError.hidden = true;
  try {
    const response = await fetch("/api/operation/" + encodeURIComponent(operation) + "/cancel", {
      method: "POST",
      mode: "same-origin",
      credentials: "omit",
      referrerPolicy: "same-origin",
      headers: { ...accessHeaders, "X-LIA-Action": "cancel-operation" },
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => null);
      throw new Error(detail?.error ?? "Could not request cancellation.");
    }
    if (cancellationRequestedFor === operation) connect("busy", "Cancelling operation");
  } catch (error) {
    if (cancellationRequestedFor === operation) {
      cancellationRequestedFor = undefined;
      cancelError.textContent = error.message;
      cancelError.hidden = false;
    }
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
  const rules = activeView === "overview" ? caseListRevision("classifications") : "";
  return [snapshot.runtime_status, snapshot.metadata_revision, rules].join("/");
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
      const operationId = operation?.operation_id;
      if (operationId !== cancellationRequestedFor) cancellationRequestedFor = undefined;
      cancelButton.hidden = operationId == null;
      cancelButton.disabled = operationId == null || cancellationRequestedFor === operationId || Boolean(operation.cancellation_requested);
      stopButton.hidden = !next.can_stop_view;
      const status = operation ? ["busy", cancelButton.disabled ? "Cancelling operation" : label(operation.tool)] : {
        investigating: ["busy", "Investigating"],
        ready: ["ready", "Ready"],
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

function findings(items, selected = null, reportId = null) {
  return listPanel(items, (finding) => [
    element("div", "item-title", selected ? finding.title : link(finding.title, "findings/" + finding.id)),
    element("div", "item-meta", pill(finding.kind), finding.provenance && pill(finding.provenance),
      finding.review_status && pill(finding.review_status), finding.created_at),
    element("p", "item-body", finding.body),
    element("div", "item-tag-row", evidenceButtons(finding.evidence),
      list(finding.query_ids).map((id) => savedQueryButton(id, "quiet-button", reportId))),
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
    ["runtime", "Runtime"], ["all", "All actors"],
  ].map(([value, text]) => Object.assign(element("option", "", text), { value })));
  select.value = activityActor;
  select.addEventListener("change", () => {
    activityActor = select.value;
    resetPagination();
    void render();
  });
  return element("div", "filter-bar", element("label", "", "Actor ", select));
}

// Render a small, inert Markdown subset. Keep offsets in the original line for
// the citation spans supplied by Core, including in table cells.
function reportLine(line, start, refs, reportId, end = line.length) {
  const content = [];
  const text = line.slice(start, end);
  let previous = 0;
  for (const match of text.matchAll(/\*\*([^*]+)\*\*|\x60([^\x60]+)\x60|(\[[EFQ]\d+\])(?:\(#[^()\s]+\))?/gu)) {
    const [token, bold, code, reference] = match;
    const label = reference ?? token;
    const position = start + match.index;
    content.push(text.slice(previous, match.index));
    previous = match.index + token.length;
    if (bold) {
      // A bold span may contain citations. Keep their original UTF-16 offsets.
      content.push(element("strong", "", reportLine(line, position + 2, refs, reportId, position + label.length - 2)));
      continue;
    }
    if (code) {
      // Escaped delimiters can resemble a code span. Core decides which
      // references are active even when literal backticks surround one.
      const linked = refs && Array.from(code.matchAll(/\[[EFQ]\d+\]/gu))
        .some(part => refs.has(position + 1 + part.index));
      if (linked) content.push("\x60", ...reportLine(line, position + 1, refs, reportId, position + label.length - 1), "\x60");
      else content.push(element("code", "", code));
      continue;
    }
    const citation = refs?.get(position);
    const prefix = { evidence: "E", finding: "F", query: "Q" }[citation?.kind];
    if (!prefix || label !== `[${prefix}${citation.id}]`) {
      content.push(token);
      continue;
    }
    if (citation.kind === "query") {
      content.push(savedQueryButton(citation.id, "link-button", reportId));
      continue;
    }
    const target = citation.kind === "evidence"
      ? button(label, () => void showEvidence(citation.id), "link-button")
      : button(label, () => void showReportEvidence(reportId, citation.id), "link-button");
    target.setAttribute("aria-label", `${label} ${citation.kind === "evidence" ? "Open evidence" : "Open finding"}`);
    content.push(target);
  }
  content.push(text.slice(previous));
  return content;
}

function reportTableRow(line, refs, reportId, tag) {
  const row = element("tr");
  let start = line.indexOf("|") + 1;
  let escaped = false;
  for (let i = start; i < line.length; i++) {
    if (line[i] === "|" && !escaped) {
      row.append(element(tag, "", reportLine(line, start, refs, reportId, i)));
      start = i + 1;
    }
    escaped = line[i] === "\\" && !escaped;
  }
  // A final escaped pipe is cell content, not a closing delimiter.
  if (line.slice(start).trim()) row.append(element(tag, "", reportLine(line, start, refs, reportId)));
  return row;
}

// Use only receipt IDs for links. Never parse a destination or HTML out of a claim.
function claimLink(ref, reportId) {
  const match = /^([EFQ])([1-9]\d*)$/.exec(ref);
  if (!match) return String(ref);
  const [, kind, id] = match;
  if (kind === "Q") return savedQueryButton(id, "link-button", reportId);
  return button("[" + ref + "]", () => kind === "E"
    ? void showEvidence(id) : void showReportEvidence(reportId, id), "link-button");
}

function claimReview(id, summary, article) {
  const labels = new Map([
    ["contradicted", "Contradicted"], ["unresolved", "Unresolved"],
    ["not_assessed", "Not assessed"], ["supported", "Supported"],
  ]);
  const totals = [...labels].filter(([key]) => summary[key] > 0);
  const header = element("summary", "", element("strong", "", "Claim review"),
    totals.map(([key, label]) => element("span", "claim-" + key, label + " " + count(summary[key]))));
  const body = element("div", "claim-body");
  const panel = element("details", "claim-review", header, body);
  async function load() {
    body.replaceChildren(empty("Loading checks…"));
    try {
      const ledger = (await fetchJson("/api/case/report-evidence", { id }))?.claim_ledger;
      if (ledger?.version !== 1) {
        body.replaceChildren(empty("No compatible claim review is available."));
        return;
      }
      const filter = element("select", "", new Option("All claims", ""),
        totals.map(([key, label]) => new Option(label, key)));
      filter.setAttribute("aria-label", "Filter by claim status");
      const results = element("ol", "claim-list");
      const claims = list(ledger.claims);
      function renderClaims() {
        const selected = claims.filter(c => !filter.value || c.status === filter.value);
        results.replaceChildren(...selected.map(c => {
          const status = labels.has(c.status) ? c.status : "not_assessed";
          const target = Number.isSafeInteger(c.line) && article.querySelector('[data-report-line="' + c.line + '"]');
          const jump = target ? button("Line " + c.line, () => {
            target.tabIndex = -1;
            target.focus({ preventScroll: true });
            target.scrollIntoView({ block: "center" });
          }, "link-button") : null;
          return element("li", "",
            element("div", "claim-links", element("strong", "claim-" + status, labels.get(status)),
              jump, list(c.citations).map(ref => claimLink(ref, id))),
            element("p", "", c.text),
            list(c.reasons).map(reason => element("p", "hint", reason)),
            list(c.checks).length ? description("Check details", c.checks) : null);
        }));
      }
      filter.addEventListener("change", renderClaims);
      body.replaceChildren(element("p", "hint", ledger.limitations),
        summary.omitted > 0 ? element("p", "hint", count(summary.omitted) + " additional claims omitted.") : "",
        filter, results);
      renderClaims();
    } catch (error) {
      body.replaceChildren(empty(error.message, true), button("Retry", load));
    }
  }
  panel.addEventListener("toggle", () => {
    if (panel.open && !body.childElementCount) void load();
  });
  return panel;
}

function reportView({ id, markdown, citations, title, created_at, evidence_available, verification_scope: scope }) {
  const article = element("article", "report-content");
  const byLine = new Map();
  for (const citation of list(citations)) {
    if (!byLine.has(citation.line)) byLine.set(citation.line, new Map());
    byLine.get(citation.line).set(citation.start, citation);
  }
  let code = null;
  let fence = null;
  let bullets = null;
  const lines = String(markdown ?? "").split("\n");
  let rows = null;
  const metadataStart = evidence_available ? lines.lastIndexOf("## LIA case and evidence references") : -1;
  for (let lineNumber = 0; lineNumber < lines.length; lineNumber++) {
    const line = lines[lineNumber];
    if (lineNumber === metadataStart && !code) {
      article.append(description("Case and evidence references", lines.slice(lineNumber + 1).join("\n").trim()));
      break;
    }
    const marker = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
    if (code) {
      if (marker && marker[1][0] === fence[0] && marker[1].length >= fence.length && !marker[2].trim()) {
        article.append(element("pre", "", code.join("\n")));
        code = null;
      } else code.push(line);
      continue;
    }
    const refs = byLine.get(lineNumber);
    const tableLine = /^\s*\|.*\|\s*$/.test(line);
    if (!tableLine) rows = null;
    if (rows) {
      const row = reportTableRow(line, refs, id, "td");
      row.dataset.reportLine = lineNumber + 1;
      rows.append(row);
      continue;
    }
    if (tableLine && /^\s*\|(?:\s*:?-+:?\s*\|)+\s*$/.test(lines[lineNumber + 1])) {
      rows = element("tbody");
      article.append(element("div", "table-wrap", element("table", "",
        element("thead", "", reportTableRow(line, refs, id, "th")), rows)));
      lineNumber++;
      bullets = null;
      continue;
    }
    if (marker && (marker[1][0] === "~" || !marker[2].includes("`"))) {
      fence = marker[1];
      code = [];
      bullets = null;
      continue;
    }
    const heading = /^(#{1,6})[ \t]+/.exec(line);
    if (heading) {
      article.append(element("h" + Math.min(6, heading[1].length + 1), "", reportLine(line, heading[0].length, refs, id)));
      bullets = null;
    } else if (/^[-*]\s/.test(line)) {
      if (!bullets) {
        bullets = element("ul");
        article.append(bullets);
      }
      const item = element("li", "", reportLine(line, 2, refs, id));
      item.dataset.reportLine = lineNumber + 1;
      bullets.append(item);
    } else {
      if (line.trim()) {
        const paragraph = element("p", "", reportLine(line, 0, refs, id));
        paragraph.dataset.reportLine = lineNumber + 1;
        article.append(paragraph);
      }
      bullets = null;
    }
  }
  if (code) article.append(element("pre", "", code.join("\n")));
  if (article.firstElementChild?.tagName !== "H2") article.prepend(element("h2", "", title));
  if (scope?.cited_records > 0) {
    const names = list(scope.matched_selectors).join(", ");
    const more = scope.selectors_omitted ? ` (+${count(scope.selectors_omitted)} more)` : "";
    const fields = names ? ` (${names}${more})` : "";
    const total = count(scope.cited_records);
    article.firstElementChild.after(element("p", "hint",
      `At publication, LIA verified the originals for ${count(scope.originals_verified)} of ${total} cited records. ` +
      `Field comparisons matched on ${count(scope.records_with_field_matches)} of ${total} records${fields}. ` +
      "These checks cover only the compared values. The conclusions require analyst review."));
  }
  if (scope?.claims) article.firstElementChild.after(claimReview(id, scope.claims, article));
  const quote = scope?.quote_warning;
  if (typeof quote?.warning === "string") {
    const ids = list(quote.check_ids).filter(Number.isSafeInteger);
    const more = quote.additional_checks > 0 ? " and " + count(quote.additional_checks) + " more" : "";
    const label = ids.length === 1 && !more ? "Check " : "Checks ";
    article.firstElementChild.after(element("p", "query-notice quote-warning",
      element("strong", "", label + ids.join(", ") + more + ". "), quote.warning));
  }
  const aside = element("nav", "report-index", link("All reports", "reports"),
    element("p", "hint", String(created_at).replace("T", " ").replace(/\.\d+Z$/, " UTC")));
  // On narrow screens keep every column, including evidence links, in view.
  for (const table of article.querySelectorAll("table")) {
    const labels = Array.from(table.tHead.rows[0].cells, cell => cell.textContent.trim());
    const body = table.tBodies[0];
    // Keep the original header visible when it contains links or has no matching cells.
    if (labels.length < 3 || table.tHead.querySelector("button") ||
        !Array.from(body.rows).some(row => row.cells.length >= labels.length)) continue;
    table.classList.add("stack-columns");
    for (const row of body.rows) {
      for (let i = 0; i < row.cells.length; i++) row.cells[i].dataset.label = labels[i] ?? "";
    }
  }
  const headings = article.querySelectorAll("h3");
  if (headings.length) {
    const picker = element("select", "chapter-picker", element("option", "", "Go to section"));
    picker.setAttribute("aria-label", "Go to section");
    for (const heading of headings) {
      aside.append(button(heading.textContent, () => heading.scrollIntoView({ block: "start" }), "chapter"));
      picker.append(element("option", "", heading.textContent));
    }
    picker.addEventListener("change", () => {
      headings[picker.selectedIndex - 1]?.scrollIntoView({ block: "start" });
      picker.selectedIndex = 0;
    });
    aside.append(picker);
  }
  if (evidence_available) aside.append(button("Evidence details", () => void showReportEvidence(id)));
  return element("div", "report-reader", aside, article);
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
  if (view === "traces") {
    const data = await fetchJson("/api/case/traces", id ? { id, after: before, limit: pageSize } : params);
    const header = element("header", "panel-header", element("h2", "", id ? "Model trace" : "Recorded runs"),
      id ? link("All runs", "traces") : null);
    return element("section", "panel", header, renderTraces(data, id),
      pageOffset || data.truncated ? pager(data.items.length, data, data.next_after ?? data.next_before) : null);
  }
  if (view === "reports" && id != null) {
    const report = await fetchJson("/api/case/reports", { id });
    return reportView(report);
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

function updateCoverage() {
  if (activeView === "classifications") content.firstElementChild?.replaceWith(coveragePanel());
}

async function calculateCoverage() {
  coverageLoading = true;
  coverageError = null;
  updateCoverage();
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
    updateCoverage();
  }
}

function coveragePanel() {
  const control = button(coverageLoading ? "Calculating…" : "Calculate coverage", () => void calculateCoverage());
  control.disabled = coverageLoading;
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

function eventChart() {
  const bins = list(overviewVolume?.buckets);
  if (volumeError) return empty(volumeError, true);
  if (!bins.length) return element("div", "volume-empty", overviewVolume
    ? "No UTC timestamps to plot. Choose a source and its local clock in Events." : "Loading event counts…");

  const local = overviewVolume.time_basis === "source_local";
  const clock = local ? "Source-local · #" + overviewVolume.source : "UTC";
  const peak = Math.max(1, ...bins.map(bin => bin.count));
  const unit = 10 ** Math.floor(Math.log10(peak));
  const top = Math.max(2, Math.ceil(peak / unit) * unit);
  const bars = element("div", "volume-bars");
  const day = date => date.slice(0, 10);
  const format = date => day(date) + " " + date.slice(11, 16);
  const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });
  const chart = element("div", "volume-chart");
  for (const tick of [top, top / 2, 0]) {
    chart.append(element("div", "chart-grid", element("span", "", compact.format(tick))));
  }
  const step = Math.max(1, Math.ceil(bins.length / 8));
  const labels = [ "minute", "hour" ].includes(overviewVolume.interval);
  // Keep source-local dates independent of the browser's timezone. Subtract
  // a day only for a bucket ending exactly at the next midnight.
  const end = bins.at(-1).end;
  const lastDay = end.slice(11, 19) === "00:00:00"
    ? new Date(Date.parse(day(end)) - 1).toISOString().slice(0, 10) : day(end);
  const crossYear = bins[0].start.slice(0, 4) !== lastDay.slice(0, 4);
  for (const [index, bin] of bins.entries()) {
    const tick = labels ? bin.start.slice(11, 16)
      : overviewVolume.interval === "year" ? bin.start.slice(0, 4)
      : overviewVolume.interval === "month" || crossYear ? bin.start.slice(0, 7) : day(bin.start).slice(5);
    const text = format(bin.start) + " – " + format(bin.end) + " " + clock + " (end exclusive) · " + count(bin.count) + " events"
      + (bin.suspicious ? " · " + count(bin.suspicious) + " suspicious" : "");
    const range = local
      ? { source: overviewVolume.source, time_basis: "source_local", local_from: bin.start, local_to: bin.end }
      : { from: bin.start, to: bin.end };
    const slot = button("", () => openTimeline(range), "volume-slot");
    slot.disabled = bin.count === 0;
    slot.setAttribute("aria-label", text);
    const bar = element("span", "volume-bar");
    bar.style.height = (bin.count ? Math.max(1, 100 * bin.count / top) : 0) + "%";
    if (bin.suspicious) {
      const cap = element("span", "suspicious-bar");
      cap.style.height = 100 * bin.suspicious / bin.count + "%";
      bar.append(cap);
    }
    const tooltip = element("span", "chart-tooltip", text);
    tooltip.setAttribute("aria-hidden", "true");
    slot.append(bar, tooltip);
    if (index % step === 0) slot.append(element("span", "chart-label" + (index % (step * 2) ? " minor" : ""), tick));
    bars.append(slot);
  }
  chart.append(bars);
  const prettyDate = date => new Date(day(date)).toLocaleDateString("en-GB", {
    month: "short", day: "numeric", year: "numeric", timeZone: "UTC",
  });
  const period = prettyDate(bins[0].start) + (day(bins[0].start) !== lastDay ? " – " + prettyDate(lastDay) : "");
  const key = element("div", "chart-key", element("span", "", "Events"),
    bins.some(bin => bin.suspicious) ? element("span", "suspicious", "Suspicious") : null);
  const heading = element("div", "volume-header", element("h2", "", "Event volume"), key,
    element("span", "period", period + " · " + clock));
  return element("div", "volume", heading, chart);
}

function volumePanel() {
  const files = link([icon("folder", 15), count(overviewCounts?.sources) +
    (overviewCounts?.sources === 1 ? " source" : " sources"), icon("chevron", 14)], "files");
  const classified = link([icon("layers", 15), count(snapshot.counts?.active_classifications) +
    " active rules", icon("chevron", 14)], "classifications");
  const summary = element("div", "record-stats", element("span", "", "Indexed events"),
    element("strong", "", count(overviewCounts?.records)), files, classified);
  const panel = element("section", "panel volume-panel", summary, eventChart());
  if (overviewVolume) {
    const notice = incompleteNotice(overviewVolume, "Partial time coverage");
    if (notice) panel.append(notice);
    else if (overviewVolume.unknown_timestamps) {
      const clock = overviewVolume.time_basis === "source_local" ? "source-local" : "UTC";
      panel.append(element("p", "query-notice",
        count(overviewVolume.unknown_timestamps) + " events without a " + clock + " timestamp are excluded from the chart."));
    }
    if (overviewVolume.classification_error) panel.append(element("p", "query-notice", overviewVolume.classification_error));
  }
  return panel;
}

function summaryRow(item, tasks) {
  const kind = tasks ? "task" : item.kind;
  const meta = tasks ? [pill(item.status)] : [
    element("span", "", label(kind)),
    item.evidence?.length ? element("span", "", item.evidence.length +
      (item.evidence.length > 1 ? " records" : " record")) : null,
    item.query_ids?.length ? element("span", "", item.query_ids.length +
      (item.query_ids.length > 1 ? " queries" : " query")) : null,
  ];
  const target = link([element("span", "finding-ref", (tasks ? "T" : "F") + item.id),
    element("div", "insight", element("strong", "", item.title), element("div", "summary-meta", meta)),
    icon("chevron", 16)], (tasks ? "todos/" : "findings/") + item.id);
  target.className = "summary-row";
  return target;
}

let tasksTab = false;

function progressPanel() {
  const body = element("div", "summary-list");
  const headings = element("header", "tab-header");
  const section = element("section", "panel progress-panel", headings, body);
  const all = link(["View all", icon("arrow", 15)], "findings");
  const tabs = ["Findings", "Open tasks"].map((name, index) => {
    const tab = button(name, () => {
      tasksTab = Boolean(index);
      display();
    }, "tab");
    const total = index ? list(snapshot.open_todos).length : snapshot.counts?.findings;
    tab.append(element("span", "counter", count(total) +
      (index && total >= 5 && snapshot.counts?.todos > total ? "+" : "")));
    return tab;
  });
  function display() {
    for (const [i, tab] of tabs.entries()) tab.setAttribute("aria-pressed", String(tasksTab === Boolean(i)));
    all.href = tasksTab ? "#todos" : "#findings";
    const listItems = tasksTab ? list(snapshot.open_todos) : list(overviewGraph?.findings).slice(0, 5);
    body.replaceChildren(...listItems.map(item => summaryRow(item, tasksTab)));
    if (!listItems.length) body.append(empty(tasksTab ? "No open tasks." :
      overviewGraph ? "No findings saved yet." : "Loading findings…"));
  }
  headings.append(...tabs, all);
  display();
  return section;
}

function updateOverview() {
  cleanupGraph?.();
  cleanupGraph = null;
  const network = overviewGraph && assetNetwork(overviewGraph);
  let right;
  if (network?.nodes.length) {
    const expand = link(["Explore map", icon("expand", 15)], "assets");
    right = element("section", "panel map-preview", element("header", "panel-header",
      element("h2", "", "Asset map"), expand));
    cleanupGraph = renderGraph(right, network, { preview: true, truncated: graphLimited(overviewGraph) });
  } else {
    right = panel("Recent activity", [
      element("div", "sample-invite", icon("assets", 18),
        link(["Explore identifiers in verified records", icon("arrow", 16)], "assets/sample")),
      activity(list(snapshot.activity).slice(0, 4), true),
    ], "activity", true);
  }
  content.replaceChildren(volumePanel(), element("div", "overview-grid", progressPanel(), right));
  if (overviewError) content.prepend(empty(overviewError, true));
  if (stateError) content.prepend(empty(stateError, true));
}

function graphLimited(graph) {
  return ["entities", "relations", "findings"].some(key => snapshot.counts?.[key] > graph[key].length);
}

function findingRevision() {
  return [snapshot.counts?.finding_reviews, snapshot.graph_edit].join("/");
}

function graphRevision() {
  const { entities, relations, findings } = snapshot.counts ?? {};
  return [entities, relations, findings, findingRevision()].join("/");
}

async function assets(token) {
  const target = element("section", "panel graph-panel");
  content.replaceChildren(empty("Loading assets…"));
  const saved = await fetchJson("/api/case/graph");
  if (token !== generation) return;
  let network = assetNetwork(saved);
  const sample = assetRoute === "sample" || (!assetRoute && !network.nodes.length);
  if (sample) {
    content.replaceChildren(empty("Checking identifiers against original records…"));
    try {
      network = assetNetwork(saved, await readLogs("assets"));
    } catch (error) {
      if (token === generation) content.replaceChildren(empty(error.message, true), link("Show saved assets", "assets/saved"));
      return;
    }
  }
  if (token !== generation) return;
  content.replaceChildren(target);
  cleanupGraph = renderGraph(target, network, {
    showEvidence, openTimeline, focusId: assetRoute, truncated: !sample && graphLimited(saved),
  });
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
        if (!content.querySelector(".volume-panel")) content.replaceChildren(empty("Loading case…"));
        await refreshState();
        if (token !== generation) return;
      }
      const revision = metadataRevision();
      const graphVersion = graphRevision();
      if (!background || renderedGraphRevision !== graphVersion) {
        const graph = await fetchJson("/api/case/graph");
        if (token !== generation) return;
        overviewGraph = graph;
        renderedGraphRevision = graphVersion;
      }
      if (background && revision === renderedMetadataRevision) return;
      const logs = await readLogs("overview");
      if (token !== generation) return;
      overviewCounts = logs;
      overviewError = null;
      renderedMetadataRevision = revision;
      try {
        const clock = initialClock(logs);
        const volume = await readLogs("timeline", { interval: "auto", ...clock });
        if (token !== generation) return;
        if (clock.source) {
          volume.source = clock.source;
          // A source-scoped histogram lacks the case-wide inventory warning.
          volume.inventory_scope = logs.inventory;
          if (logs.inventory?.unindexed || logs.inventory?.missing || logs.inventory?.stale) volume.complete = false;
        }
        overviewVolume = volume;
        volumeError = null;
      } catch (error) {
        if (token !== generation) return;
        overviewVolume = null;
        volumeError = error.message;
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
    if (activeView === "assets") return await assets(token);
    if (["todos", "reports", "activity", "classifications", "traces"].includes(activeView)) {
      if (!background) content.replaceChildren(empty("Loading…"));
      const revision = caseListRevision(activeView);
      const section = await caseView(activeView, caseItemId);
      if (token === generation) {
        if (activeView === "classifications") {
          if (revision !== renderedCaseRevision) coverage = null;
          content.replaceChildren(coveragePanel(), section);
        } else content.replaceChildren(section);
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
      const revision = findingRevision();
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
      renderedFindingRevision = revision;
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

async function showReportEvidence(id, finding = null) {
  const token = ++evidenceGeneration;
  const title = finding ? "F" + finding + " at publication" : "Report #" + id + " evidence";
  openDrawer(title, empty("Loading evidence details…"));
  try {
    const receipt = await fetchJson("/api/case/report-evidence", { id });
    if (token !== evidenceGeneration || !drawer.open) return;
    if (finding) {
      const saved = list(receipt?.findings).find(item => String(item.finding_id) === String(finding));
      const detail = saved?.body != null ? findings([{ ...saved, id: finding }], finding, id)
        : empty("No finding snapshot is available for this report.");
      openDrawer(title, element("div", "report-finding", detail, link("View current finding", "findings/" + finding)));
      return;
    }
    const details = receipt == null ? empty("This report has no evidence receipt.")
      : element("pre", "log-full", JSON.stringify(receipt, null, 2));
    openDrawer(title, details);
  } catch (error) {
    if (token !== evidenceGeneration || !drawer.open) return;
    const retry = button("Retry", () => void showReportEvidence(id, finding));
    drawerContent.replaceChildren(empty(error.message, true), retry);
    retry.focus();
  }
}

function savedGroupLabel(item) {
  if (item.key == null) return item.key_sha256 ? "SHA-256 " + item.key_sha256 : "Label unavailable";
  return [item.key === "" ? "(empty)" : item.key, item.key_type && " (" + item.key_type + ")",
    item.key_truncated ? " (clipped)" : null];
}

function savedQueryView(data) {
  const { selector, measurement = {} } = data.payload ?? data;
  const items = list(measurement.items);
  const patterns = data.kind === "count" && Array.isArray(measurement.patterns);
  const range = measurement.capture_range ?? {};
  const offset = range.start_offset;
  const meta = [["Captured", blank(data.captured_at)]];
  let rows;
  if (data.kind === "count") {
    meta.push([patterns ? "Records in scope" : "Matching records", count(measurement.records ?? data.result_count)]);
    for (const [name, value] of [
      ["With UTC time", measurement.with_utc_timestamp], ["Without UTC time", measurement.without_utc_timestamp],
      ["With local time", measurement.with_local_timestamp], ["Without local time", measurement.without_local_timestamp],
      ["Truncated for pattern search", measurement.omitted?.pattern_truncated_records],
      ["Unavailable for pattern search", measurement.omitted?.pattern_unavailable_records],
    ]) {
      if (value != null) meta.push([name, count(value)]);
    }
  } else if (data.kind === "group") {
    meta.push(["Captured groups", count(data.result_count)], ["Total groups", count(measurement.total_groups)],
      ["Groups before", range.groups_before == null ? "—" : count(range.groups_before)],
      ["Groups after", range.groups_after == null ? "—" : count(range.groups_after)],
      ["Matching records", count(measurement.matching_records)], ["Grouped records", count(measurement.grouped_records)],
      ["Excluded records", count(measurement.excluded_records)]);
  } else if (data.kind === "query") {
    meta.push(["Records on saved page", count(data.result_count)], selector?.after_id != null
      ? ["After record", count(selector.after_id)] : ["Page offset", count(measurement.offset ?? selector?.offset ?? 0)],
      ["More matches", measurement.truncated == null ? "—" : measurement.truncated ? "Yes" : "No"]);
    rows = element("div", "item-tag-row", evidenceButtons(items.map(item => item.id)));
  } else {
    meta.push(["Results", count(data.result_count)]);
  }
  if (patterns || data.kind === "group") {
    const columns = [["Row", "cell-number"]];
    if (!patterns) columns.push(["Rank", "cell-number"]);
    columns.push([patterns ? "Pattern" : "Group", "cell-mono"], ["Count", "cell-number"], ["Representative", ""]);
    const captures = (patterns ? measurement.patterns : items).map((item, i) => ({ ...item, row: i + 1 }));
    rows = table(columns, captures, item => {
      const cells = patterns ? [item.pattern, count(item.records)]
        : [offset == null ? "—" : count(offset + item.row), savedGroupLabel(item), count(item.count)];
      return [count(item.row), ...cells, item.representative_id == null ? "—" : evidenceButtons([item.representative_id])];
    }, "No captured rows.");
  }
  return element("div", "",
    element("dl", "evidence-meta", meta.flatMap(([name, value]) => [element("dt", "", name), element("dd", "", value)])),
    element("p", "item-meta", "Historical measurement. Open a record to verify its original evidence."),
    patterns ? element("p", "hint", "A record can match more than one pattern.") : null,
    incompleteNotice({ ...measurement, complete: data.complete }, "Incomplete at capture"),
    rows, description("Saved selector and coverage", data));
}

async function showSavedQuery(id, reportId = null) {
  const token = ++evidenceGeneration;
  const title = reportId == null ? `Saved query Q${id}` : `Q${id} at publication`;
  openDrawer(title, empty("Loading saved query…"));
  try {
    // Use the hash-verified capture referenced by this publication.
    const data = reportId == null ? await fetchJson("/api/case/saved-queries", { id })
      : list((await fetchJson("/api/case/report-evidence", { id: reportId }))?.queries)
        .find(item => String(item.query_id) === String(id));
    if (token !== evidenceGeneration || !drawer.open) return;
    openDrawer(title, data ? savedQueryView(data) : empty("No saved query snapshot is available for this report."));
  } catch (error) {
    if (token !== evidenceGeneration || !drawer.open) return;
    const retry = button("Retry", () => void showSavedQuery(id, reportId));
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
      ["Record", data.id ?? id], ["Source", data.path],
      ["Indexed original time", data.indexed_time?.original_timestamp_omitted
        ? "Value exceeds display limit" : data.indexed_time?.original_timestamp],
      ["Indexed local time", data.indexed_time?.local_timestamp],
      ["Indexed UTC", data.indexed_time?.timestamp],
      ["Start line", data.start_line],
      ["End line", data.end_line], ["Byte offset", data.byte_offset], ["Byte length", data.byte_length],
      ["Position space", data.offset_space], ["SHA-256", data.sha256], [statusLabel, data.status],
    ];
    if (data.materialized) rows.push(["Record text", "Materialized copy"]);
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
      meta, notice, controls,
      !readable && data.status === "missing"
        ? element("p", "query-notice", "The original file is missing. Only indexed metadata is available for this record.")
        : messageText(data.raw, data.payload_available, false, "log-full"),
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
  const item = /^(todos|reports|traces)\/([1-9]\d*)$/.exec(route);
  caseItemId = item?.[2] ?? null;
  const assetMatch = /^assets(?:\/(sample|saved|[1-9]\d*))?$/.exec(route);
  assetRoute = assetMatch?.[1];
  const view = assetMatch ? "assets" : route;
  activeView = findingId ? "findings" : item?.[1] ?? (Object.hasOwn(views, view) ? view : "overview");
  resetPagination();
  renderedMetadataRevision = undefined;
  renderedFindingsCount = undefined;
  renderedFindingRevision = undefined;
  renderedCaseRevision = undefined;
  const title = views[activeView];
  document.querySelector("#title").textContent = title;
  document.title = title + " · LIA";
  const eventView = ["timeline", "files", "groups", "classifications"].includes(activeView);
  const historyView = ["activity", "traces"].includes(activeView);
  const mainTab = eventView ? "timeline" : historyView ? "activity"
    : ["todos", "findings"].includes(activeView) ? "overview" : activeView;
  document.querySelector("#event-nav").hidden = !eventView;
  document.querySelector("#activity-nav").hidden = !historyView;
  document.querySelector("#explore-events").hidden = activeView !== "overview";
  window.scrollTo(0, 0);
  for (const anchor of document.querySelectorAll("#navigation a, .subnav a, .tools a")) {
    if (anchor.hash === "#" + (anchor.closest(".subnav") ? activeView : mainTab)) anchor.setAttribute("aria-current", "page");
    else anchor.removeAttribute("aria-current");
  }
  void render();
}

window.addEventListener("hashchange", navigate);
refreshButton.addEventListener("click", async () => {
  const token = generation;
  await refreshState();
  if (token === generation) void render();
});
cancelButton.addEventListener("click", () => void cancelOperation());
stopButton.addEventListener("click", () => {
  if (window.confirm("Stop this dashboard server? The saved case will remain available.")) void stopView();
});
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
  const findingReviewsChanged = findingRevision() !== renderedFindingRevision;
  const findingsChanged = activeView === "findings"
    && (newFindings || findingReviewsChanged) && (!readingDetails || findingId != null);
  const graphChanged = activeView === "overview" && renderedGraphRevision !== graphRevision();
  if ((((metadataChanged || graphChanged) && !readingDetails) || findingsChanged) && !stateError && !coverageLoading) {
    void render(true);
    return;
  }
  if (changed && !readingDetails && activeView === "overview") updateOverview();
  const revision = caseListRevision(activeView);
  const listChanged = revision == null ? changed : revision !== renderedCaseRevision;
  if (["todos", "reports", "activity", "classifications"].includes(activeView)
    && caseItemId == null && pageOffset === 0 && !readingDetails && listChanged && !stateError) {
    void render(true);
  }
}, 4000);
