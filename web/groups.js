const PAGE_SIZE = 40;
const WINDOWS_FIELDS = ["/winlog/channel", "/winlog/event_id"];
const CLASSIFICATIONS = [["", "All records"], ["unreviewed", "Unreviewed"],
  ["benign", "Benign"], ["suspicious", "Suspicious"], ["undetermined", "Undetermined"]];
const NUMBERS = new Intl.NumberFormat();

function element(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const child of children.flat()) if (child != null) node.append(child);
  return node;
}

function button(label, click, className = "quiet-button") {
  const node = element("button", className, label);
  node.type = "button";
  node.addEventListener("click", click);
  return node;
}

function select(options) {
  return element("select", "", options.map(([value, label]) =>
    Object.assign(element("option", "", label), { value })));
}

function number(value) {
  return Number.isFinite(value) ? NUMBERS.format(value) : "—";
}

function pointerList(text) {
  const source = text.trim();
  let names;
  try {
    names = source.startsWith("[") ? JSON.parse(source) : source.split(",").map(field => field.trim());
  } catch {
    throw new Error("Enter field paths separated by commas, or a JSON array of paths.");
  }
  if (!Array.isArray(names) || names.length < 1 || names.length > 4
    || names.some(field => typeof field !== "string" || !field)) {
    throw new Error("Enter one to four field paths.");
  }
  const paths = names.map(field => field.startsWith("/") ? field : "/" + field.split(".")
    .map(segment => segment.replaceAll("~", "~0").replaceAll("/", "~1")).join("/"));
  if (new Set(paths).size !== paths.length) throw new Error("Choose distinct field paths.");
  return paths;
}

function columnLabel(path) {
  if (path === WINDOWS_FIELDS[0]) return "Channel";
  if (path === WINDOWS_FIELDS[1]) return "Event ID";
  return path;
}

function notice(label, error = false) {
  const node = element("p", error ? "empty error" : "empty", label);
  node.setAttribute("role", error ? "alert" : "status");
  return node;
}

function incomplete(result) {
  if (result.complete !== false) return null;
  const omitted = result.omitted ?? {};
  const inventory = result.inventory_scope ?? {};
  const exclusions = [[omitted.truncated_candidates, "truncated"], [omitted.unparsed_candidates, "unparsed"],
    [omitted.unavailable_records, "unavailable"], [omitted.unknown_timestamps, "undated"],
    [omitted.imprecise_timestamps, "imprecisely dated"], [result.source_scope?.filtered_records, "filtered"]]
    .filter(([count]) => count > 0).map(([count, label]) => `${number(count)} ${label} records`);
  const inputs = [[inventory.unindexed, "unindexed"], [inventory.stale, "stale"], [inventory.missing, "missing"],
    [inventory.unavailable, "unavailable"]].filter(([count]) => count > 0)
    .map(([count, label]) => `${number(count)} ${label} files`);
  const details = [...exclusions, ...inputs];
  return element("p", "query-notice", details.length ? `Incomplete counts · ${details.join(" · ")}` : "Incomplete counts");
}

function compact(label, characters) {
  const preview = Array.from(label).slice(0, characters + 1);
  return preview.length > characters ? preview.slice(0, characters).join("") + "…" : label;
}

export function groupsView({ readLogs, openTimeline }) {
  const mode = select([["windows", "Windows Event Log"], ["fields", "Custom fields"], ["normalized", "Normalized text"]]);
  const fields = Object.assign(element("input", ""), {
    type: "text", placeholder: "winlog.channel, winlog.event_id", maxLength: 1200,
  });
  const fieldControl = element("label", "", "Field paths", fields);
  fieldControl.hidden = true;
  const source = Object.assign(element("input", ""), {
    type: "text", inputMode: "numeric", placeholder: "All sources", size: 10, maxLength: 19,
  });
  const classification = select(CLASSIFICATIONS);
  const apply = Object.assign(element("button", "quiet-button", "Apply"), { type: "submit" });
  const controls = element("form", "filter-bar", element("label", "", "Group by", mode),
    fieldControl, element("label", "", "Source ID", source), element("label", "", "Classification", classification), apply);
  const validation = element("div", "");
  const result = element("div", "");
  const panel = element("div", "panel", controls, validation, result);
  const detailContent = element("div", "panel-body");
  const detailTitle = element("h2", "", "Group pattern");
  detailTitle.tabIndex = -1;
  const detail = element("aside", "detail-pane", element("header", "panel-header", detailTitle,
    button("Close", closeDetail)), detailContent);
  detail.hidden = true;
  const view = element("section", "", panel, detail);
  let paths = WINDOWS_FIELDS;
  let parameters = { fields: JSON.stringify(paths) };
  let history = [0];
  let revision = 0;
  let queue = Promise.resolve();
  let detailTrigger;

  mode.addEventListener("change", () => { fieldControl.hidden = mode.value !== "fields"; });
  controls.addEventListener("submit", event => {
    event.preventDefault();
    try {
      const nextPaths = mode.value === "normalized" ? []
        : mode.value === "windows" ? WINDOWS_FIELDS : pointerList(fields.value);
      const sourceId = source.value.trim();
      if (sourceId && (!/^[1-9][0-9]*$/.test(sourceId) || BigInt(sourceId) > 9223372036854775807n)) {
        throw new Error("Enter a valid positive source ID.");
      }
      paths = nextPaths;
      parameters = { fields: paths.length ? JSON.stringify(paths) : null, source: sourceId,
        classification: classification.value };
      validation.replaceChildren();
      void load([0]);
    } catch (error) {
      validation.replaceChildren(notice(error.message, true));
    }
  });
  view.addEventListener("keydown", event => {
    if (event.key === "Escape" && !detail.hidden) closeDetail();
  });
  view.addEventListener("lia-refresh", () => void load(history));
  queueMicrotask(() => void load(history));
  return view;

  function closeDetail(restoreFocus = true) {
    if (detail.hidden) return;
    detail.hidden = true;
    view.classList.remove("workbench-split");
    if (restoreFocus !== false) detailTrigger?.focus();
    detailTrigger = null;
  }

  function openDetail(row, anchor) {
    detailTrigger = anchor;
    const pattern = element("pre", "log-full", row.key ?? "Pattern unavailable");
    detailContent.replaceChildren(element("p", "hint", `${number(row.count)} records`), pattern);
    if (row.key_truncated) detailContent.append(element("p", "hint", "Pattern preview is truncated."));
    view.classList.add("workbench-split");
    detail.hidden = false;
    detailTitle.focus();
  }

  function show(data) {
    const rows = Array.isArray(data.items) ? data.items : [];
    const content = [];
    const partial = incomplete(data);
    if (partial) content.push(partial);
    if (data.classification_complete === false) {
      content.push(element("p", "query-notice", data.classification_error || "Unreviewed counts unavailable."));
    }
    if (rows.length) {
      const labels = paths.length ? paths.map(columnLabel) : ["Pattern"];
      const headings = [...labels.map(label => [label, ""]), ["Count", "cell-number"], ["Unreviewed", "cell-number"]];
      if (!paths.length) headings.push(["Pattern details", ""]);
      const header = element("tr", "", headings.map(([label, style]) =>
        Object.assign(element("th", style, label), { scope: "col" })));
      const body = element("tbody", "", rows.map(row => groupRow(row, data)));
      const grid = element("table", "data-grid", element("thead", "", header), body);
      grid.setAttribute("aria-label", "Event groups");
      content.push(element("div", "table-wrap", grid));
    } else {
      content.push(notice(paths.length ? "No groups contain all selected fields." : "No matching groups."));
    }
    const previous = button("Previous", () => void load(history.slice(0, -1)));
    const next = button("Next", () => void load([...history, data.next_offset]));
    previous.disabled = history.length <= 1;
    next.disabled = data.next_offset == null;
    if (!previous.disabled || !next.disabled) {
      const page = element("nav", "pager", element("span", "hint", `Page ${number(history.length)}`), previous, next);
      page.setAttribute("aria-label", "Group pages");
      content.push(page);
    }
    result.replaceChildren(...content);
  }

  function groupRow(row, data) {
    const values = paths.length ? paths.map((_, index) => row.key_fields?.[index]?.label ?? "—")
      : [row.key ?? "Pattern unavailable"];
    const selectable = data.membership_replayable !== false && data.bucket_scope && row.key_sha256;
    const open = () => openTimeline({ within: JSON.stringify({ ...data.bucket_scope, key_sha256: row.key_sha256 }) });
    const cells = values.map((value, index) => {
      const label = compact(value, paths.length ? 56 : 120) || "(empty)";
      const control = index === 0 && selectable ? button(label, open, "link-button") : label;
      const cell = element("td", "cell-mono", control);
      const field = row.key_fields?.[index];
      if (field?.field_type) cell.title = `${field.label}${field.truncated ? "…" : ""} (${field.field_type})`;
      return cell;
    });
    const pending = row.unreviewed ?? (parameters.classification === "unreviewed" ? row.count
      : parameters.classification ? 0 : null);
    cells.push(element("td", "cell-number", number(row.count)), element("td", "cell-number", number(pending)));
    if (!paths.length) {
      const details = button("Details", event => openDetail(row, event.currentTarget), "link-button");
      cells.push(element("td", "", details));
    }
    const node = element("tr", "", cells);
    if (selectable) node.addEventListener("click", event => {
      if (!event.target.closest("button")) open();
    });
    return node;
  }

  async function load(nextHistory) {
    const ticket = ++revision;
    const query = { ...parameters, offset: nextHistory.at(-1), limit: PAGE_SIZE };
    const current = () => view.isConnected && ticket === revision;
    panel.setAttribute("aria-busy", "true");
    closeDetail(false);
    result.replaceChildren(notice("Loading groups…"));
    const request = queue.then(() => current() ? readLogs("groups", query) : null);
    queue = request.catch(() => {});
    try {
      const data = await request;
      if (!current() || !data) return;
      history = nextHistory;
      show(data);
    } catch (error) {
      if (current()) result.replaceChildren(notice(error.message, true));
    } finally {
      if (current()) panel.removeAttribute("aria-busy");
    }
  }
}
