import { icon } from "./icons.js";

const PAGE_SIZE = 40;
const STATUS = [
  ["unreviewed", "Unreviewed"],
  ["benign", "Benign"],
  ["suspicious", "Suspicious"],
  ["undetermined", "Undetermined"],
];
const NUMBERS = new Intl.NumberFormat();
const VALID_ID = /^[1-9][0-9]*$/;
const SOURCE_LOCAL = "source_local";
const EMPTY_FILTERS = { source: "", q: "", field: "", value_json: "", from: "", to: "",
  time_basis: "utc", classification: null, group: null, within: null };

export function initialClock(overview, scope = {}) {
  const source = overview?.local_clock_source;
  if (!source || scope.group || scope.within || (scope.source && String(scope.source) !== source)) return {};
  return { source, time_basis: SOURCE_LOCAL };
}

function element(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const child of children.flat()) if (child != null) node.append(child);
  return node;
}

function action(label, run, className = "quiet-button") {
  const control = element("button", className, label);
  control.type = "button";
  control.addEventListener("click", run);
  return control;
}

function option(value, label) {
  const node = element("option", "", label);
  node.value = value;
  return node;
}

function input(type, placeholder = "") {
  return Object.assign(element("input", ""), { type, placeholder });
}

function labelled(label, control) {
  return element("label", "timeline-control", label, control);
}

function sourceName(path, id) {
  if (typeof path !== "string" || !path) return `Source ${id ?? "—"}`;
  return path.split(/[\\/]/).filter(Boolean).at(-1) || path;
}

function safeId(value, exact) {
  const id = exact ?? (typeof value === "string" || Number.isSafeInteger(value) ? String(value) : "");
  return VALID_ID.test(id) ? id : null;
}

function timeLabel(value) {
  return typeof value === "string" ? value.replace("T", " ").replace(/Z$/, "") : "—";
}

function inputTime(value) {
  return value ? value.slice(0, 19).replace(" ", "T") : "";
}

function clockInput(value, basis) {
  if (!value) return "";
  const time = value.length === 16 ? `${value}:00` : value;
  return basis === SOURCE_LOCAL ? time : `${time}Z`;
}

function displayedBoundMatches(control, bound, basis) {
  return clockInput(control.value, basis) === clockInput(inputTime(bound), basis);
}

function compareTimes(left, right, basis) {
  if (basis !== SOURCE_LOCAL) return Date.parse(left) - Date.parse(right);
  // Date.parse interprets offsetless times in the browser's timezone.
  const wallClock = (value) => {
    const [whole, fraction = ""] = value.replace(" ", "T").split(".");
    return `${whole}.${fraction.padEnd(9, "0")}`;
  };
  const a = wallClock(left);
  const b = wallClock(right);
  return a < b ? -1 : a > b ? 1 : 0;
}

function validSource(value) {
  return VALID_ID.test(value) && BigInt(value) <= 9223372036854775807n;
}

function fieldsFor(record) {
  if (typeof record.parsed_fields_json === "string") {
    try {
      return JSON.parse(record.parsed_fields_json, (_, value, context) =>
        typeof value === "number" && Number.isInteger(value) && !Number.isSafeInteger(value)
          ? context?.source ?? value : value);
    } catch {
      return null;
    }
  }
  return record.parsed_fields;
}

function columnValue(fields, path) {
  // Core treats bare names (including dots) as literal object keys.
  if (Array.isArray(fields) && !path.startsWith("/")) return undefined;
  const parts = path.startsWith("/")
    ? path.slice(1).split("/").map((part) => part.replaceAll("~1", "/").replaceAll("~0", "~"))
    : [path];
  let value = fields;
  for (const key of parts) {
    if (!value || typeof value !== "object" || !Object.hasOwn(value, key)) return undefined;
    if (Array.isArray(value) && !/^(0|[1-9][0-9]*)$/.test(key)) return undefined;
    value = value[key];
  }
  if (typeof value === "number" && Number.isInteger(value) && !Number.isSafeInteger(value)) return "Open original";
  return typeof value === "string" ? value : JSON.stringify(value);
}

function statusLabel(status) {
  return STATUS.find(([key]) => key === status)?.[1];
}

function statusDot(status) {
  const dot = element("span", `timeline-dot status-${status}`);
  dot.setAttribute("aria-hidden", "true");
  return dot;
}

export function createTimeline({ readLogs, showEvidence, incompleteNotice, previewNotice }) {
  let filters = { ...EMPTY_FILTERS };
  let automaticScope = {};
  let interval = "auto";
  let order = "time";
  let chartBounds = {};
  let histogram;
  let histogramKey;
  let histogramError;
  let anchor = null;
  let selected = null;
  let result;
  let gridError;
  let page = 0;
  let cursors = [null];
  let revision = 0;
  let queue = Promise.resolve();
  let sourcesLoaded = false;
  const sources = new Map();
  const fields = new Set();
  let fieldSource;
  const columns = [];

  const sourceBox = input("search", "All sources");
  sourceBox.inputMode = "numeric";
  sourceBox.maxLength = 19;
  sourceBox.setAttribute("list", "timeline-source-options");
  const sourceOptions = element("datalist", "");
  sourceOptions.id = "timeline-source-options";
  sourceBox.setAttribute("aria-label", "Source ID");
  sourceBox.title = "Select a source or type its numeric ID";
  const textBox = input("search", "Search event text…");
  textBox.setAttribute("aria-label", "Search event text");
  textBox.maxLength = 512;
  const fieldBox = input("text", "Field or /path");
  fieldBox.title = "Use a literal field name or a JSON Pointer such as /object/field for nested fields.";
  fieldBox.setAttribute("list", "timeline-field-options");
  fieldBox.maxLength = 128;
  const fieldOptions = element("datalist", "");
  fieldOptions.id = "timeline-field-options";
  const valueBox = input("text", 'e.g. 200 or "accepted"');
  valueBox.maxLength = 4096;
  const localOption = option(SOURCE_LOCAL, "Source-local");
  const clockBox = element("select", "", option("utc", "UTC"), localOption);
  clockBox.title = "Source-local time uses the recorded clock of one selected source";
  const fromLabel = element("span", "");
  const toLabel = element("span", "");
  const bucketLabel = element("span", "");
  const fromBox = input("datetime-local");
  const toBox = input("datetime-local");
  fromBox.step = toBox.step = "1";
  const intervalBox = element("select", "",
    option("auto", "Auto"), option("minute", "Minute"), option("hour", "Hour"),
    option("day", "Day"), option("week", "Week"), option("month", "Month"), option("year", "Year"),
  );
  intervalBox.setAttribute("aria-label", "Event histogram interval");
  const orderBox = element("select", "", option("time", "Timestamp"), option("record", "Record ID"));
  const apply = Object.assign(element("button", "primary-button", "Search"), { type: "submit" });
  const checks = new Map(STATUS.map(([status]) => [status, input("checkbox")]));
  const classifications = element("fieldset", "timeline-classifications",
    element("legend", "timeline-sr", "Classification"),
    STATUS.map(([status, label]) => element("label", "timeline-classification",
      checks.get(status), statusDot(status), label,
    )),
  );
  const scope = element("div", "timeline-scope");
  const feedback = element("p", "timeline-feedback");
  feedback.hidden = true;
  feedback.role = "alert";
  const clearTime = action("", () => {
    filters = { ...filters, from: "", to: "" };
    chartBounds = {};
    anchor = null;
    syncControls();
    resetPage();
    void load();
  });
  const clearGroup = action(["Group", icon("close", 13)], () => {
    automaticScope = null;
    filters = { ...filters, group: null, within: null };
    syncControls();
    resetPage();
    void load();
  });
  clearGroup.setAttribute("aria-label", "Clear group");
  const reset = action("Reset", () => { void refresh(true); }, "link-button");
  const applied = element("span", "timeline-applied");
  scope.append(clearGroup, clearTime, applied, reset);
  const advanced = element("div", "timeline-advanced",
    element("div", "timeline-ranges", labelled("Field", fieldBox), labelled("JSON value", valueBox),
      labelled("Time basis", clockBox), labelled(fromLabel, fromBox), labelled(toLabel, toBox)),
    classifications,
  );
  advanced.id = "timeline-advanced";
  const showFilters = action([icon("filter", 16), "Filters"], () => expandFilters(advanced.hidden));
  showFilters.setAttribute("aria-controls", advanced.id);
  function expandFilters(open) {
    advanced.hidden = !open;
    showFilters.setAttribute("aria-expanded", String(open));
  }
  expandFilters(false);
  const filterForm = element("form", "timeline-filters",
    element("div", "timeline-inputs",
      element("label", "timeline-search", icon("search", 17), textBox), sourceBox, showFilters, apply),
    advanced, scope,
    sourceOptions, fieldOptions, feedback,
  );

  const chart = element("div", "timeline-chart");
  const chartSummary = element("p", "timeline-summary");
  chartSummary.setAttribute("aria-live", "polite");
  const legend = element("div", "timeline-legend",
    STATUS.map(([status, name]) => element("span", "", statusDot(status), name)));
  const chartPanel = element("section", "timeline-histogram",
    element("header", "timeline-toolbar", element("h2", "", "Event volume"), legend, labelled(bucketLabel, intervalBox)),
    chart, chartSummary);
  chartPanel.setAttribute("aria-label", "Event histogram");

  const columnBox = input("text", "Field or /path");
  columnBox.title = fieldBox.title;
  columnBox.setAttribute("list", "timeline-field-options");
  columnBox.setAttribute("aria-label", "Column field");
  columnBox.maxLength = 128;
  const columnItems = element("div", "timeline-column-items");
  columnBox.addEventListener("input", () => columnBox.setCustomValidity(""));
  const addColumn = () => {
    const name = columnBox.value.trim();
    if (!name || columns.includes(name)) return;
    if (name.startsWith("/") && (/~(?![01])/.test(name) || name.split("/").length > 17)) {
      columnBox.setCustomValidity("Use up to 16 path segments. Escape ~ as ~0 and / as ~1 inside each segment.");
      columnBox.reportValidity();
      return;
    }
    columns.push(name);
    columnBox.value = "";
    renderColumns();
    renderTable();
  };
  const columnForm = element("form", "timeline-column-form", columnBox, action("Add column", addColumn), columnItems);
  columnForm.addEventListener("submit", (event) => { event.preventDefault(); addColumn(); });
  const columnMenu = element("details", "timeline-columns",
    element("summary", "quiet-button", icon("columns", 15), "Columns"), columnForm);
  columnMenu.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      columnMenu.open = false;
      columnMenu.querySelector("summary").focus();
    }
  });
  columnMenu.addEventListener("focusout", (event) => {
    if (event.relatedTarget && !columnMenu.contains(event.relatedTarget)) columnMenu.open = false;
  });
  const tableArea = element("div", "timeline-results");
  const pageText = element("span", "timeline-page-caption");
  pageText.setAttribute("aria-live", "polite");
  const back = action("Previous", () => { if (page > 0) { page--; void load(); } });
  const next = action("Next", () => {
    const id = safeId(result?.next_after_id, result?.next_after_id_text);
    if (!id || !result?.truncated) return;
    cursors[++page] = id;
    void load();
  });
  const gridPanel = element("section", "timeline-grid-panel",
    element("header", "timeline-toolbar", element("h2", "", "Records"), labelled("Order", orderBox), columnMenu),
    tableArea, element("div", "timeline-pagination", pageText, back, next),
  );
  const root = element("div", "timeline-workbench", filterForm, chartPanel, gridPanel);

  function resetPage() { page = 0; cursors = [null]; }

  function syncClockControls() {
    localOption.disabled = !validSource(sourceBox.value.trim()) || Boolean(filters.within || filters.group);
    const clock = clockBox.value === SOURCE_LOCAL ? "source-local" : "UTC";
    fromLabel.textContent = `From (${clock})`;
    toLabel.textContent = `To (${clock}, exclusive)`;
    bucketLabel.textContent = filters.time_basis === SOURCE_LOCAL ? "Source-local" : "UTC";
  }

  function syncControls() {
    const inherited = filters.within?.scope;
    sourceBox.value = inherited?.source ?? filters.source ?? "";
    textBox.value = filters.q;
    fieldBox.value = filters.field;
    valueBox.value = filters.value_json;
    clockBox.value = filters.time_basis;
    fromBox.value = inputTime(filters.from);
    toBox.value = inputTime(filters.to);
    for (const [status, check] of checks) {
      const allowed = inherited?.classification?.includes(status) ?? true;
      check.disabled = !allowed || inherited?.classification?.length === 1;
      check.checked = allowed && (filters.classification?.includes(status) ?? true);
    }
    intervalBox.value = interval;
    orderBox.value = order;
    clearTime.hidden = !filters.from && !filters.to;
    if (!clearTime.hidden) {
      const clock = filters.time_basis === SOURCE_LOCAL ? "source-local" : "UTC";
      const bounds = [filters.from && "≥ " + timeLabel(filters.from), filters.to && "< " + timeLabel(filters.to)];
      const range = bounds.filter(Boolean).join(" · ") + " " + clock;
      clearTime.replaceChildren(element("span", "", range), icon("close", 13));
      clearTime.setAttribute("aria-label", "Clear range " + range);
    }
    clearGroup.hidden = !filters.group && !filters.within;
    renderScope();
    sourceBox.disabled = Boolean(filters.within);
    syncClockControls();
  }

  function renderScope() {
    const inherited = filters.within?.scope;
    const source = inherited?.source ?? filters.source;
    const description = [
      source && (sources.get(String(source)) || "Source #" + source),
      filters.q && "Text contains “" + filters.q + "”",
      filters.field && filters.field + " = " + filters.value_json,
      filters.time_basis === SOURCE_LOCAL && clearTime.hidden && "Source-local time",
      (filters.classification ?? inherited?.classification)?.map(statusLabel).join(", "),
    ].filter(Boolean).join(" · ");
    applied.textContent = description;
    applied.title = description;
    applied.hidden = !description;
    scope.hidden = clearTime.hidden && clearGroup.hidden && applied.hidden;
  }

  function readFilters() {
    // The group already carries its restrictions. Clearing it should release them.
    const inherited = filters.within?.scope;
    const source = inherited?.source ? "" : sourceBox.value.trim();
    const field = fieldBox.value.trim();
    const value_json = valueBox.value.trim();
    const classification = [...checks].filter(([, check]) => check.checked).map(([name]) => name);
    const time_basis = clockBox.value;
    if (source && !validSource(source)) {
      throw new Error("Enter a numeric source ID, or leave it blank for all sources.");
    }
    if (time_basis === SOURCE_LOCAL && (!source || filters.within || filters.group)) {
      throw new Error("Select one indexed source and clear any group filter to use source-local time.");
    }
    const bound = (control, old) => {
      // A chart selection may carry finer precision than the date control shows.
      const sameClock = time_basis === filters.time_basis
        && (time_basis !== SOURCE_LOCAL || source === String(filters.source ?? ""));
      return sameClock && displayedBoundMatches(control, old, time_basis) ? old : clockInput(control.value, time_basis);
    };
    const from = bound(fromBox, filters.from);
    const to = bound(toBox, filters.to);
    if (Boolean(field) !== Boolean(value_json)) throw new Error("Enter both the field name and its JSON value.");
    if (value_json) {
      try { JSON.parse(value_json); }
      catch { throw new Error('Enter a JSON value. Use quotes around text, such as "accepted".'); }
    }
    if (!classification.length) throw new Error("Select at least one classification.");
    if (from && to && compareTimes(from, to, time_basis) >= 0) throw new Error("The end of the range must be after its start.");
    return { ...filters, source, q: textBox.value.trim(), field, value_json, time_basis, from, to,
      classification: classification.length === (inherited?.classification ?? STATUS).length ? null : classification };
  }

  sourceBox.addEventListener("input", () => {
    if (clockBox.value === SOURCE_LOCAL && filters.time_basis === SOURCE_LOCAL
        && sourceBox.value.trim() !== String(filters.source ?? "")) {
      if (displayedBoundMatches(fromBox, filters.from, SOURCE_LOCAL)) fromBox.value = "";
      if (displayedBoundMatches(toBox, filters.to, SOURCE_LOCAL)) toBox.value = "";
    }
    syncClockControls();
  });
  clockBox.addEventListener("change", () => {
    // A UTC interval is not an interval on an unanchored source clock.
    const sameBasis = clockBox.value === filters.time_basis;
    fromBox.value = sameBasis ? inputTime(filters.from) : "";
    toBox.value = sameBasis ? inputTime(filters.to) : "";
    syncClockControls();
  });

  filterForm.addEventListener("submit", (event) => {
    event.preventDefault();
    try {
      const updated = readFilters();
      const localSourceChanged = updated.time_basis === SOURCE_LOCAL && updated.source !== String(filters.source ?? "");
      if (localSourceChanged || filters.time_basis !== updated.time_basis || filters.from !== updated.from || filters.to !== updated.to) {
        chartBounds = { from: updated.from, to: updated.to };
        anchor = null;
      }
      filters = updated;
      automaticScope = null;
      feedback.hidden = true;
      syncControls();
      resetPage();
      void load();
    } catch (error) {
      expandFilters(true);
      feedback.textContent = error.message;
      feedback.hidden = false;
    }
  });
  intervalBox.addEventListener("change", () => { interval = intervalBox.value; anchor = null; void load(false, false); });
  orderBox.addEventListener("change", () => { automaticScope = null; order = orderBox.value; resetPage(); void load(); });

  function commonParams() {
    return { source: filters.source, q: filters.q, group: filters.group,
      within: filters.within ? JSON.stringify(filters.within) : null,
      classification: filters.classification?.join(","),
      field: filters.field, value_json: filters.value_json };
  }

  function timeParams({ from, to }) {
    return filters.time_basis === SOURCE_LOCAL ? { time_basis: SOURCE_LOCAL, local_from: from, local_to: to } : { from, to };
  }

  function findFields(value, prefix = "", depth = 0) {
    if (!value || typeof value !== "object" || depth > 3 || fields.size >= 100) return;
    for (const [key, item] of Object.entries(value)) {
      if (fields.size >= 100) break;
      const path = `${prefix}/${key.replaceAll("~", "~0").replaceAll("/", "~1")}`;
      fields.add(!prefix && !Array.isArray(value) && key && !key.startsWith("/") ? key : path);
      findFields(item, path, depth + 1);
    }
  }

  function renderOptions() {
    sourceOptions.replaceChildren(...Array.from(sources, ([id, name]) => option(id, `${name} · #${id}`)));
    fieldOptions.replaceChildren(...[...fields].sort().map((name) => option(name, name)));
    renderScope();
  }

  function renderColumns() {
    columnItems.replaceChildren(...columns.map((field) => action(`Remove ${field}`, () => {
      columns.splice(columns.indexOf(field), 1);
      renderColumns();
      renderTable();
    }, "link-button")));
  }

  function bucketRange(index, extend) {
    automaticScope = null;
    const bins = histogram.buckets;
    if (!extend || anchor == null) anchor = index;
    const first = bins[Math.min(anchor, index)];
    const last = bins[Math.max(anchor, index)];
    const basis = filters.time_basis;
    const from = histogram.from && compareTimes(histogram.from, first.start, basis) > 0 ? histogram.from : first.start;
    const to = histogram.to && compareTimes(histogram.to, last.end, basis) < 0 ? histogram.to : last.end;
    filters = { ...filters, from, to };
    syncControls();
    resetPage();
    void load();
  }

  function renderChart() {
    const previousFocus = document.activeElement?.dataset?.timelineBucket;
    const basis = filters.time_basis;
    const clock = basis === SOURCE_LOCAL ? "source-local" : "UTC";
    const bins = histogram?.buckets ?? [];
    const problem = histogramError ?? (histogram?.available === false
      ? histogram.classification_error || "The event histogram is unavailable." : null);
    legend.hidden = Boolean(problem || !bins.length || histogram.classification_complete === false);
    if (problem || !bins.length) {
      chart.replaceChildren(element("p", problem ? "timeline-feedback" : "timeline-empty",
        problem ?? (histogram ? "No matching timestamped records." : "Loading event volume…")));
    } else {
      const peak = bins.reduce((max, bin) => Math.max(max, bin.count), 1);
      const labelsKnown = histogram.classification_complete !== false;
      const sameDay = bins[0].start.slice(0, 10) === bins.at(-1).start.slice(0, 10);
      const showClock = ["minute", "hour"].includes(histogram.interval);
      const axis = element("div", "timeline-axis");
      axis.setAttribute("aria-hidden", "true");
      const ticks = Math.min(bins.length, 6);
      for (let i = 0; i < ticks; ++i) {
        const index = Math.floor(i * bins.length / ticks);
        const start = timeLabel(bins[index].start);
        const text = sameDay && showClock ? start.slice(11, 16) : showClock ? start.slice(5, 16) : start.slice(0, 10);
        const tick = element("span", "", text);
        tick.style.left = 100 * index / bins.length + "%";
        axis.append(tick);
      }
      const scale = element("div", "timeline-scale", NUMBERS.format(peak), element("span", "", "0"));
      scale.setAttribute("aria-hidden", "true");
      const bars = bins.map((bin, index) => {
        const stamp = timeLabel(bin.start) + " " + clock;
        const count = NUMBERS.format(bin.count) + " records";
        const breakdown = labelsKnown ? STATUS.map(([status, label]) =>
          element("span", "", statusDot(status), label, element("b", "", NUMBERS.format(bin[status] ?? 0)))) : [];
        const tip = element("span", "timeline-tip", stamp, element("strong", "", count), breakdown);
        tip.setAttribute("aria-hidden", "true");
        tip.style.setProperty("--position", 100 * (index + 0.5) / bins.length + "%");
        const hit = action("", (event) => bucketRange(index, event.shiftKey), "timeline-bucket");
        hit.dataset.timelineBucket = String(index);
        const details = labelsKnown ? STATUS.map(([key, name]) => name + " " + (bin[key] ?? 0)) : [];
        hit.setAttribute("aria-label", [stamp, count, ...details].join(", "));
        hit.setAttribute("aria-pressed", String(Boolean(filters.from || filters.to)
          && (!filters.from || compareTimes(bin.end, filters.from, basis) > 0)
          && (!filters.to || compareTimes(bin.start, filters.to, basis) < 0)));
        const height = element("span", "timeline-volume");
        height.style.height = `${100 * bin.count / peak}%`;
        height.setAttribute("aria-hidden", "true");
        if (labelsKnown) {
          for (const [status] of STATUS) if (bin[status] > 0) {
            const segment = element("span", `timeline-segment status-${status}`);
            segment.style.flexGrow = bin[status];
            height.append(segment);
          }
        } else height.append(element("span", "timeline-segment status-unreviewed"));
        hit.append(height, tip);
        return hit;
      });
      chart.replaceChildren(scale, element("div", "timeline-plot", bars), axis);
      if (previousFocus != null) bars[Number(previousFocus)]?.focus({ preventScroll: true });
    }
    const notes = [];
    if (bins.length) notes.push(`${timeLabel(histogram.from ?? bins[0].start)} – ${timeLabel(histogram.to ?? bins.at(-1).end)} ${clock}`);
    if (bins.length && histogram.interval && (histogram.interval !== interval || histogram.interval_step > 1)) {
      const unit = histogram.interval;
      notes.push(histogram.interval_step > 1 ? `${histogram.interval_step} ${unit}s per bucket`
        : `Shown by ${unit}`);
    }
    if (histogram?.unknown_timestamps > 0) {
      const missing = basis === SOURCE_LOCAL ? "a source-local timestamp" : "a UTC timestamp";
      notes.push(`${NUMBERS.format(histogram.unknown_timestamps)} without ${missing}`);
    }
    if (!problem && histogram?.classification_complete === false) notes.push("Classification breakdown unavailable");
    if (!problem && histogram?.complete === false) notes.push("Partial coverage");
    chartSummary.replaceChildren(...[notes.join(" · "),
      bins.length > 1 ? element("span", "timeline-hint", "Shift-click to extend the range") : null,
      histogram?.unknown_timestamps > 0 && order === "time" && !filters.from && !filters.to
        ? action("View in record order", () => { automaticScope = null; order = "record"; syncControls(); resetPage(); void load(); }, "link-button") : null,
    ].filter(Boolean));
  }

  function renderTable() {
    const rows = result?.items ?? [];
    const local = filters.time_basis === SOURCE_LOCAL;
    const notices = result ? [incompleteNotice?.(result), previewNotice?.(result, "timeline")].filter(Boolean) : [];
    let output;
    if (gridError || !rows.length) {
      const message = gridError ?? (result ? (result.complete === false
        ? "No matches in the evaluated records." : "No records match these filters.") : "Loading records…");
      output = element("p", gridError ? "timeline-feedback" : "timeline-empty", message);
    } else {
      const heads = ["Evidence", local ? "Timestamp (source-local)" : "Timestamp (UTC)", "Source", "Classification", ...columns, "Message"];
      const header = element("tr", "", heads.map((name) => Object.assign(element("th", "", name), { scope: "col" })));
      const body = rows.map((record) => {
        const id = safeId(record.id, record.id_text);
        const status = statusLabel(record.classification);
        const fields = fieldsFor(record);
        const unavailable = record.parsed_fields_deferred ? "Preview deferred"
          : record.parsed_fields_truncated ? "Preview truncated"
          : record.parse_failed ? "Parse failed" : fields == null ? "No field preview" : null;
        const timestamp = local ? record.local_timestamp : record.timestamp;
        const time = element("td", "timeline-compact timeline-time", timestamp ? timeLabel(timestamp) : "Unknown");
        if (!timestamp && record.original_timestamp) time.title = `Original timestamp ${record.original_timestamp}`;
        const idControl = id ? action([icon("eye", 15), `E${id}`], () => open(id), "timeline-evidence") : "—";
        if (id) idControl.setAttribute("aria-label", `Open evidence record ${id}`);
        const source = element("td", "timeline-source", record.relative_path ?? sourceName(record.path, record.source_id));
        if (record.path) source.title = record.path;
        const line = element("tr", id === selected && id ? "timeline-selected" : "",
          element("td", "timeline-compact", idControl), time, source,
          element("td", "timeline-class", status ? [statusDot(record.classification), status] : "—"),
          columns.map((name) => {
            if (unavailable) return Object.assign(element("td", "timeline-field", element("em", "", unavailable)),
              { title: "Open the evidence record to inspect the original." });
            const value = columnValue(fields, name);
            return Object.assign(element("td", "timeline-field", value ?? "—"), { title: value ?? "Field missing" });
          }),
          element("td", "timeline-message", record.raw_available === false || record.raw == null
            ? "Original text unavailable" : `${record.raw}${record.raw_truncated ? "…" : ""}`),
        );
        if (id) line.addEventListener("click", (event) => {
          if (!event.target.closest("button, a") && window.getSelection()?.type !== "Range") open(id);
        });
        function open(key) {
          tableArea.querySelector(".timeline-selected")?.classList.remove("timeline-selected");
          line.classList.add("timeline-selected");
          selected = key;
          void showEvidence(key);
        }
        return line;
      });
      const table = element("table", "timeline-grid", element("thead", "", header), element("tbody", "", body));
      table.setAttribute("aria-label", "Timeline records");
      output = element("div", "timeline-table-wrap", table);
    }
    tableArea.replaceChildren(...notices, output);
    pageText.textContent = rows.length ? `${NUMBERS.format(page * PAGE_SIZE + 1)}–${NUMBERS.format(page * PAGE_SIZE + rows.length)}` : "";
    back.disabled = page === 0;
    next.disabled = !result?.truncated || !safeId(result.next_after_id, result.next_after_id_text);
  }

  function load(forceChart = false, refreshRows = true) {
    const current = ++revision;
    refreshRows ||= !result;
    const source = String(filters.source || filters.within?.scope?.source || "");
    if (fieldSource !== source) {
      fieldSource = source;
      fields.clear();
      renderOptions();
    }
    const filtersForChart = { ...commonParams(), ...timeParams(chartBounds), interval };
    const chartKey = JSON.stringify(filtersForChart);
    const rowOrder = filters.time_basis === SOURCE_LOCAL
      ? { sort: order === "time" ? "local_timestamp" : "record_id" }
      : { timeline: order === "time" };
    const filtersForGrid = { ...commonParams(), ...timeParams(filters), ...rowOrder, limit: PAGE_SIZE, after_id: cursors[page] };
    if (histogramKey !== chartKey || forceChart) {
      histogramKey = null;
      histogram = null;
      histogramError = null;
      renderChart();
    } else renderChart();
    if (refreshRows) {
      tableArea.setAttribute("aria-busy", "true");
      result = null;
      gridError = null;
      renderTable();
      back.disabled = next.disabled = true;
    }
    queue = queue.catch(() => {}).then(async () => {
      if (current !== revision) return;
      if (refreshRows) {
        try {
          const value = await readLogs("records", filtersForGrid);
          if (current !== revision) return;
          result = value;
          for (const record of result.items ?? []) {
            const id = safeId(record.source_id, record.source_id_text);
            if (id && record.path) sources.set(id, sourceName(record.path, id));
            findFields(fieldsFor(record));
          }
        } catch (error) {
          if (current !== revision) return;
          gridError = error.message;
          result = null;
        }
        tableArea.removeAttribute("aria-busy");
        renderOptions();
        renderTable();
      }
      if (histogramKey !== chartKey) {
        try {
          const value = await readLogs("timeline", filtersForChart);
          if (current !== revision) return;
          histogram = value;
          histogramKey = chartKey;
          histogramError = null;
        } catch (error) {
          if (current !== revision) return;
          histogramError = error.message;
        }
        renderChart();
      }
      if (!sourcesLoaded && current === revision) {
        try {
          const response = await readLogs("sources", { limit: 80 });
          if (current !== revision) return;
          for (const source of response.items ?? []) {
            const id = safeId(source.id, source.id_text);
            if (id) sources.set(id, sourceName(source.path, id));
          }
          sourcesLoaded = true;
          renderOptions();
        } catch {
          // Records already loaded can still supply source choices.
        }
      }
    });
    return queue;
  }

  function setFilters(nextFilters) {
    filters = { ...EMPTY_FILTERS, ...nextFilters };
    if (filters.time_basis === SOURCE_LOCAL) {
      filters.from = nextFilters.local_from ?? "";
      filters.to = nextFilters.local_to ?? "";
    }
    chartBounds = { from: filters.from, to: filters.to };
    anchor = null;
    selected = null;
    feedback.hidden = true;
    resetPage();
    syncControls();
  }

  async function refresh(reset = false) {
    sourcesLoaded = false;
    const scope = reset ? {} : automaticScope;
    if (scope) {
      const current = ++revision;
      const overview = await readLogs("overview").catch(() => null);
      if (current !== revision) return;
      automaticScope = scope;
      // Keep records visible without comparing different sources' wall times.
      const clock = initialClock(overview, scope);
      const noUtc = overview?.records > 0 && overview.records === overview.unknown_timestamps;
      const defaultOrder = noUtc && !clock.source ? "record" : "time";
      if (reset || defaultOrder !== order || (clock.time_basis ?? "utc") !== filters.time_basis
          || (clock.source && clock.source !== filters.source)) {
        order = defaultOrder;
        setFilters({ ...scope, ...clock });
      }
    }
    return load(true);
  }

  syncControls();
  renderChart();
  renderColumns();
  renderTable();
  return {
    element: root,
    setFilters(next) {
      // Explicit time bounds or clock selections always win over dashboard defaults.
      automaticScope = next.time_basis || next.from || next.to || next.local_from || next.local_to ? null : next;
      setFilters(next);
    },
    refresh,
    deactivate() { revision++; },
  };
}
