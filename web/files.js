const FILE_PAGE_SIZE = 40;
const DETAIL_PAGE_SIZE = 10;
const count = new Intl.NumberFormat();
const size = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
const statuses = {
  indexed: "Indexed",
  unindexed: "Unindexed",
  stale: "Stale",
  missing: "Missing",
  unavailable: "Unavailable",
  archived: "Archived",
  relocated: "Relocated",
  historical: "Historical",
};

function element(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const child of children.flat()) {
    if (child != null) node.append(child);
  }
  return node;
}

function button(label, action, className = "quiet-button") {
  const node = element("button", className, label);
  node.type = "button";
  node.addEventListener("click", action);
  return node;
}

function number(value) {
  return Number.isFinite(value) ? count.format(value) : "—";
}

function bytes(value) {
  if (!Number.isFinite(value)) return "—";
  let amount = value;
  for (const unit of ["B", "KiB", "MiB", "GiB", "TiB"]) {
    if (amount < 1024 || unit === "TiB") return `${size.format(amount)} ${unit}`;
    amount /= 1024;
  }
}

function status(value) {
  const tone = ({ stale: "warning", missing: "danger", unavailable: "danger" })[value];
  return element("span", tone ? "pill " + tone : "pill", statuses[value] ?? "Unknown");
}

function hash(value) {
  if (!value) return null;
  const node = element("code", "lia-file-hash", value);
  node.title = value;
  return node;
}

function message(text, error = false) {
  const node = element("p", error ? "empty error" : "empty", text);
  node.setAttribute("role", error ? "alert" : "status");
  return node;
}

function facts(rows) {
  return element("dl", "lia-file-facts", rows
    .filter(([, value]) => value != null)
    .flatMap(([label, value]) => [element("dt", "", label), element("dd", "", value)]));
}

function heading(label, className = "") {
  const node = element("th", className, label);
  node.scope = "col";
  return node;
}

function pager(label, previous, next) {
  const before = button("Previous", previous);
  const after = button("Next", next);
  const summary = element("span", "hint");
  summary.setAttribute("aria-live", "polite");
  const node = element("nav", "pager", summary, before, after);
  node.setAttribute("aria-label", label);
  return { node, before, after, summary };
}

function fileKey(file) {
  return file.inventory_id != null ? `inventory:${file.inventory_id}` : `source:${file.source_id}`;
}

function fileName(file, multipleRoots) {
  if (multipleRoots && file.root_label) return `${file.root_label}/${file.relative_path}`;
  return file.relative_path;
}

function revisionItem(revision, displayedSource, openSource) {
  const source = revision.source_id === displayedSource
    ? element("span", "hint", `Source #${revision.source_id}`)
    : button(`Source #${revision.source_id}`, () => openSource(revision.source_id), "link-button");
  const state = revision.archived_source ? "Archived source"
    : !revision.active_source ? "Historical source"
    : revision.latest_for_source ? "Current index" : "Earlier batch";
  return element("li", "",
    element("div", "lia-file-heading", element("strong", "", `Batch #${revision.batch_id}`), source),
    element("div", "hint", `${state} · ${bytes(revision.byte_size)} · ${number(revision.records)} records`),
    hash(revision.sha256));
}

function scopeItem(scope) {
  const coverage = ({
    indexed_revision: "Indexed revision",
    earlier_revision: "Earlier indexed revision only",
    unknown: "Revision metadata unavailable",
  })[scope.revision_coverage];
  const filters = [
    ["From (inclusive)", scope.from],
    ["To (exclusive)", scope.to],
    ["Contains", scope.contains == null ? null : scope.contains + (scope.contains_truncated ? "…" : "")],
    ["Regex", scope.regex == null ? null : scope.regex + (scope.regex_truncated ? "…" : "")],
  ];
  return element("li", "",
    element("div", "lia-file-heading", element("strong", "", `Batch #${scope.revision.batch_id}`),
      element("span", "hint", coverage)),
    filters.some(([, value]) => value != null) ? facts(filters) : element("p", "hint", "No selection filters"),
    scope.provenance === "legacy_source_options" ? element("div", "hint", "Saved import options") : null,
    hash(scope.revision.sha256));
}

/**
 * Files and indexed history share the same read-only view. An in-place
 * lia-refresh event updates the mounted page and an open details pane.
 */
export function filesView({ readLogs, openTimeline }) {
  const search = element("input", "");
  search.type = "search";
  search.maxLength = 512;
  search.placeholder = "Filter paths";
  search.setAttribute("aria-label", "Filter paths");
  const submit = element("button", "quiet-button", "Filter");
  submit.type = "submit";
  const inventory = element("span", "hint");
  const filters = element("form", "filter-bar", element("label", "", search), submit, inventory);
  const notice = element("div", "");
  const body = element("tbody", "");
  const table = element("table", "data-grid lia-files-table",
    element("thead", "", element("tr", "",
      heading("File"), heading("Size", "cell-number"), heading("Status"), heading("Records", "cell-number"))),
    body);
  table.setAttribute("aria-label", "Files");
  const grid = element("div", "table-wrap", table);
  grid.hidden = true;
  const pageControls = pager("File pages", () => loadFiles(offsets.slice(0, -1), query),
    () => loadFiles([...offsets, page.next_offset], query));
  pageControls.node.hidden = true;

  const detailTitle = element("h2", "");
  detailTitle.tabIndex = -1;
  const close = button("Close", closeDetail);
  const detailBody = element("div", "");
  const details = element("aside", "detail-pane", element("header", "lia-file-heading", detailTitle, close), detailBody);
  details.id = "lia-file-details";
  details.setAttribute("aria-label", "File details");
  details.hidden = true;
  const pane = element("div", "", filters, notice, grid, pageControls.node);
  const split = element("div", "workbench-split lia-files-layout", pane, details);
  const view = element("section", "lia-files", split);

  let query = "";
  let offsets = [0];
  let page;
  let selection;
  let detailRequest;
  let listRevision = 0;
  let detailRevision = 0;
  let queue = Promise.resolve();

  filters.addEventListener("submit", event => {
    event.preventDefault();
    void loadFiles([0], search.value);
  });
  view.addEventListener("keydown", event => {
    if (event.key === "Escape" && !details.hidden) closeDetail();
  });
  view.addEventListener("lia-refresh", async () => {
    void loadTotals();
    await loadFiles(offsets, query);
    if (detailRequest) void loadDetail(detailRequest);
  });
  queueMicrotask(() => {
    void loadFiles(offsets, query);
    void loadTotals();
  });
  return view;

  function read(resource, params, current) {
    // Both routes share the dashboard's log slot. Drop obsolete queued work
    // before it reaches the server.
    const response = queue.then(() => current() ? readLogs(resource, params) : null);
    queue = response.catch(() => {});
    return response;
  }

  async function loadTotals() {
    try {
      const result = await read("overview", {}, () => view.isConnected);
      const stats = result?.inventory;
      inventory.textContent = stats ? [
        number(stats.files) + " registered", number(stats.present) + " present",
        number(stats.indexed) + " indexed", number(stats.unindexed) + " unindexed",
        number(stats.fully_read) + " read in full",
        stats.review_scope && number(stats.reviewed_no_finding) + " reviewed without findings",
      ].filter(Boolean).join(" · ") : "";
    } catch {
      inventory.textContent = "File totals unavailable";
    }
  }

  async function loadFiles(nextOffsets, nextQuery) {
    const revision = ++listRevision;
    const offset = nextOffsets.at(-1);
    const current = () => view.isConnected && revision === listRevision;
    pane.setAttribute("aria-busy", "true");
    pageControls.before.disabled = true;
    pageControls.after.disabled = true;
    if (!page) notice.replaceChildren(message("Loading files…"));
    try {
      const result = await read("files", { q: nextQuery, offset, limit: FILE_PAGE_SIZE }, current);
      if (!current()) return;
      query = nextQuery;
      offsets = nextOffsets;
      page = result;
      const focusedRow = body.contains(document.activeElement)
        ? document.activeElement.closest("tr")?.dataset.fileKey : null;
      const rows = page.items.map(file => renderRow(file, page.multiple_roots));
      body.replaceChildren(...rows);
      grid.hidden = rows.length === 0;
      pageControls.node.hidden = rows.length === 0 && offset === 0;
      pageControls.summary.textContent = rows.length
        ? `${number(offset + 1)}–${number(offset + rows.length)}` : "0 files";
      notice.replaceChildren(...(rows.length ? []
        : [message(query ? "No files match this path filter." : "No files have been discovered or indexed.")]));
      updateSelection();
      if (focusedRow) {
        const button = rows.find(row => row.dataset.fileKey === focusedRow)?.querySelector("button");
        (button ?? search).focus({ preventScroll: true });
      }
    } catch (error) {
      if (current()) notice.replaceChildren(message(error.message, true));
    } finally {
      if (current()) {
        pane.removeAttribute("aria-busy");
        pageControls.before.disabled = offsets.length < 2;
        pageControls.after.disabled = page?.next_offset == null;
      }
    }
  }

  function renderRow(file, multipleRoots) {
    const label = fileName(file, multipleRoots);
    const select = button(label, event => {
      event.stopPropagation();
      selectFile(file, label, event.detail === 0);
    }, "lia-file-select");
    select.title = label;
    select.setAttribute("aria-controls", "lia-file-details");
    const digest = hash(file.sha256);
    if (digest) {
      const basis = file.sha256_basis === "indexed_revision" ? "Indexed" : "Observed";
      digest.title = `${basis} SHA-256 ${file.sha256}`;
    }
    const row = element("tr", "",
      element("td", "", select, digest),
      element("td", "cell-number", bytes(file.byte_size)),
      element("td", "", status(file.status)),
      element("td", "cell-number", number(file.records)));
    row.dataset.fileKey = fileKey(file);
    row.addEventListener("click", () => selectFile(file, label, false));
    return row;
  }

  function updateSelection() {
    for (const row of body.rows) {
      const selected = selection?.key === row.dataset.fileKey;
      row.toggleAttribute("data-selected", selected);
      row.querySelector("button").setAttribute("aria-pressed", String(selected));
    }
  }

  function selectFile(file, label, focus) {
    const lookup = file.inventory_id != null ? { id: file.inventory_id } : { source: file.source_id };
    selection = { key: fileKey(file), lookup, label };
    updateSelection();
    details.hidden = false;
    split.setAttribute("data-inspecting", "");
    detailTitle.textContent = label;
    detailBody.replaceChildren(message("Loading file details…"));
    if (focus || details.getBoundingClientRect().top >= window.innerHeight) detailTitle.focus();
    void loadDetail({ lookup, revisionOffsets: [0], scopeOffsets: [0] });
  }

  function closeDetail() {
    ++detailRevision;
    const row = Array.from(body.rows).find(row => row.dataset.fileKey === selection?.key);
    selection = null;
    detailRequest = null;
    details.hidden = true;
    split.removeAttribute("data-inspecting");
    updateSelection();
    (row?.querySelector("button") ?? search).focus({ preventScroll: true });
  }

  async function loadDetail(request) {
    const revision = ++detailRevision;
    const current = () => view.isConnected && revision === detailRevision && selection != null;
    const { lookup, revisionOffsets, scopeOffsets } = request;
    const offset = revisionOffsets.at(-1);
    const scopeOffset = scopeOffsets.at(-1);
    const focused = detailBody.contains(document.activeElement) ? document.activeElement : null;
    detailRequest = request;
    detailBody.setAttribute("aria-busy", "true");
    for (const control of detailBody.querySelectorAll("button")) control.disabled = true;
    try {
      const result = await read("file", { ...lookup, offset, limit: DETAIL_PAGE_SIZE, scope_offset: scopeOffset }, current);
      if (!current()) return;
      showDetail(result, request);
      if (focused?.dataset.pageControl) {
        const replacement = Array.from(detailBody.querySelectorAll("[data-page-control]"))
          .find(control => control.dataset.pageControl === focused.dataset.pageControl && !control.disabled);
        (replacement ?? detailTitle).focus({ preventScroll: true });
      } else if (focused) {
        detailTitle.focus({ preventScroll: true });
      }
    } catch (error) {
      if (!current()) return;
      detailBody.replaceChildren(message(error.message, true), button("Retry", () => loadDetail(request)));
    } finally {
      if (current()) detailBody.removeAttribute("aria-busy");
    }
  }

  function showDetail({ file, revisions, import_scopes: scopes }, request) {
    const { lookup, revisionOffsets, scopeOffsets } = request;
    const viewingHistory = lookup !== selection.lookup;
    const followSource = source => loadDetail({ lookup: { source }, revisionOffsets: [0], scopeOffsets: [0] });
    const basis = file.sha256_basis === "indexed_revision" ? "Indexed SHA-256" : "Observed SHA-256";
    const sourceState = scopes?.archived ? "Archived" : scopes?.active === false ? "Historical" : null;
    const information = facts([
      ["Full path", file.path],
      ["Input root", file.root_path],
      ["Size", file.byte_size == null ? null : bytes(file.byte_size)],
      ["File status", status(file.status)],
      ["Source state", sourceState],
      ["Source records", scopes ? number(scopes.indexed_records) : null],
      ["Filtered records", scopes ? number(scopes.filtered_records) : null],
      [basis, hash(file.sha256)],
      ["Moved to", file.relocated_to_path],
      ["Review note", file.review_note],
      ["Earlier review", file.historical_review_note],
    ]);
    const sourceId = scopes?.source_id ?? file.source_id;
    const actions = element("div", "lia-file-actions",
      viewingHistory ? button("Back to file", () =>
        loadDetail({ lookup: selection.lookup, revisionOffsets: [0], scopeOffsets: [0] })) : null,
      sourceId == null ? null : button("Open indexed records", () => openTimeline({ source: sourceId })));
    const revisionList = detailsPage(
      "Indexed revisions", revisions.items, item => revisionItem(item, sourceId, followSource),
      revisionOffsets, revisions.next_offset, offsets => loadDetail({ ...request, revisionOffsets: offsets }));
    const scopeList = scopes ? detailsPage(
      "Import scopes", scopes.import_scopes, scopeItem, scopeOffsets, scopes.next_offset,
      offsets => loadDetail({ ...request, scopeOffsets: offsets })) : null;
    detailTitle.textContent = viewingHistory ? `${selection.label} · Source #${sourceId}` : selection.label;
    detailBody.replaceChildren(information, actions, ...[revisionList, scopeList].filter(Boolean));
  }
}

function detailsPage(title, items, render, offsets, nextOffset, load) {
  const offset = offsets.at(-1);
  if (!items.length && offset === 0) return null;
  const pagination = offsets.length < 2 && nextOffset == null ? null
    : pager(`${title} pages`, () => load(offsets.slice(0, -1)), () => load([...offsets, nextOffset]));
  if (pagination) {
    pagination.before.dataset.pageControl = title + " previous";
    pagination.after.dataset.pageControl = title + " next";
    pagination.before.disabled = offsets.length < 2;
    pagination.after.disabled = nextOffset == null;
    pagination.summary.textContent = items.length ? `${number(offset + 1)}–${number(offset + items.length)}` : "0 items";
  }
  return element("section", "lia-file-section", element("h3", "", title),
    element("ul", "lia-file-list", items.map(render)), pagination?.node);
}
