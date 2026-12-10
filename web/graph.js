const PAGE_SIZE = 16;
const FILTERS = [
  ["all", "All nodes"],
  ["entities", "Entities"],
  ["findings", "Findings"],
];

function element(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text != null) el.textContent = text;
  return el;
}

function button(className, text, onClick) {
  const el = element("button", className, text);
  el.type = "button";
  el.addEventListener("click", onClick);
  return el;
}

function readable(value) {
  return String(value ?? "").replaceAll("_", " ");
}

function appendEvidence(container, ids, showEvidence) {
  if (!ids?.length) return;

  const list = element("div", "lia-graph-evidence");
  for (const id of ids) {
    list.append(button("lia-graph-link", `Record #${id}`, () => showEvidence(id)));
  }
  container.append(list);
}

function boundary(from, to) {
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  const scale = Math.max(Math.abs(dx) / (from.w / 2 + 2), Math.abs(dy) / (from.h / 2 + 2));
  return scale > 0
    ? { x: from.x + dx / scale, y: from.y + dy / scale }
    : { x: from.x, y: from.y };
}

function drawEdge(ctx, source, target, color, inferred, emphasized) {
  const start = boundary(source, target);
  const end = boundary(target, source);
  const angle = Math.atan2(end.y - start.y, end.x - start.x);

  ctx.strokeStyle = color;
  ctx.fillStyle = color;
  ctx.lineWidth = emphasized ? 2 : 1;
  ctx.setLineDash(inferred ? [4, 4] : []);
  ctx.beginPath();
  ctx.moveTo(start.x, start.y);
  ctx.lineTo(end.x, end.y);
  ctx.stroke();

  const tipLength = emphasized ? 7 : 5;
  ctx.beginPath();
  ctx.moveTo(end.x, end.y);
  ctx.lineTo(
    end.x - tipLength * Math.cos(angle - Math.PI / 6),
    end.y - tipLength * Math.sin(angle - Math.PI / 6),
  );
  ctx.lineTo(
    end.x - tipLength * Math.cos(angle + Math.PI / 6),
    end.y - tipLength * Math.sin(angle + Math.PI / 6),
  );
  ctx.closePath();
  ctx.fill();
}

/**
 * Render a bounded, navigable view of the saved investigation graph.
 * Call the returned function before replacing the tab to release its resize observer.
 */
export function renderGraph(parent, snapshot, { showEvidence }) {
  const nodes = [
    ...(snapshot.entities ?? []).map(node => ({ ...node, group: "entities" })),
    ...(snapshot.findings ?? []).map(node => ({ ...node, group: "findings" })),
  ];
  const byId = new Map(nodes.map(node => [String(node.id), node]));
  const relations = snapshot.relations ?? [];
  let filter = "all";
  let page = 0;
  let selected = null;
  let nodeButtons = new Map();
  let pendingFrame = 0;

  const section = element("section", "lia-graph");
  const tools = element("div", "lia-graph-tools");
  const filters = element("div", "lia-graph-filters");
  filters.setAttribute("role", "group");
  filters.setAttribute("aria-label", "Node type");
  const filterButtons = new Map();
  for (const [value, label] of FILTERS) {
    const control = button("lia-graph-filter", label, () => {
      filter = value;
      page = 0;
      drawBoard();
    });
    filterButtons.set(value, control);
    filters.append(control);
  }

  const search = element("input", "lia-graph-search");
  search.type = "search";
  search.placeholder = "Filter graph nodes";
  search.setAttribute("aria-label", "Filter graph nodes");
  search.addEventListener("input", () => {
    page = 0;
    drawBoard();
  });
  tools.append(filters, search);

  const layout = element("div", "lia-graph-layout");
  const chart = element("div", "lia-graph-chart");
  const board = element("div", "lia-graph-board");
  const canvas = element("canvas", "lia-graph-canvas");
  canvas.setAttribute("aria-hidden", "true");
  const lanes = element("div", "lia-graph-lanes");
  board.append(canvas, lanes);

  const footer = element("div", "lia-graph-footer");
  const count = element("span", "lia-graph-count");
  count.setAttribute("aria-live", "polite");
  const pagination = element("div", "lia-graph-pagination");
  const prev = button("lia-graph-page", "Previous", () => {
    page -= 1;
    drawBoard();
  });
  const next = button("lia-graph-page", "Next", () => {
    page += 1;
    drawBoard();
  });
  pagination.append(prev, next);
  footer.append(count, pagination);

  const legend = element("div", "lia-graph-legend");
  legend.append(
    element("span", "lia-graph-legend-observed", "Observed relationship"),
    element("span", "lia-graph-legend-inferred", "Inferred relationship"),
  );

  chart.append(board, footer, legend);
  const detail = element("aside", "lia-graph-detail");
  detail.setAttribute("aria-label", "Selected node");
  layout.append(chart, detail);
  section.append(tools, layout);
  parent.append(section);

  const resizer = new ResizeObserver(scheduleEdges);
  resizer.observe(board);
  drawBoard();

  return () => {
    resizer.disconnect();
    window.cancelAnimationFrame(pendingFrame);
  };

  function filteredNodes() {
    const query = search.value.trim().toLowerCase();
    return nodes.filter(node =>
      (filter === "all" || node.group === filter)
      && (!query || `${node.title} ${node.kind} ${node.id}`.toLowerCase().includes(query)),
    );
  }

  function openNode(id) {
    const key = String(id);
    if (!byId.has(key)) return;

    if (nodeButtons.has(key)) {
      selectNode(key);
    } else {
      filter = "all";
      search.value = "";
      page = Math.floor(nodes.findIndex(node => String(node.id) === key) / PAGE_SIZE);
      selected = key;
      drawBoard();
    }
    nodeButtons.get(key)?.focus();
  }

  function drawBoard() {
    const available = filteredNodes();
    const start = page * PAGE_SIZE;
    const visible = available.slice(start, start + PAGE_SIZE);
    nodeButtons = new Map();
    lanes.replaceChildren();

    for (const [value, control] of filterButtons) {
      control.setAttribute("aria-pressed", String(value === filter));
    }

    const groups = FILTERS.slice(1).filter(([value]) => visible.some(node => node.group === value));
    lanes.classList.toggle("lia-graph-split", groups.length > 1);
    for (const [group, title] of groups) {
      const lane = element("div", "lia-graph-lane");
      lane.append(element("h3", "lia-graph-lane-title", title));
      const grid = element("div", "lia-graph-nodes");
      for (const node of visible.filter(item => item.group === group)) {
        const key = String(node.id);
        const control = button(`lia-graph-node lia-graph-node-${group}`, null, () => selectNode(key));
        const name = node.title || `Node #${key}`;
        control.title = name;
        control.append(
          element("span", "lia-graph-node-kind", readable(node.kind)),
          element("span", "lia-graph-node-title", name),
        );
        grid.append(control);
        nodeButtons.set(key, control);
      }
      lane.append(grid);
      lanes.append(lane);
    }

    if (visible.length === 0) {
      lanes.append(element(
        "p",
        "lia-graph-empty",
        nodes.length ? "No nodes match these filters." : "No entities or findings have been saved.",
      ));
    }

    count.textContent = visible.length
      ? `${start + 1}–${start + visible.length} of ${available.length} nodes in this view`
      : "0 nodes in this view";
    prev.disabled = page === 0;
    next.disabled = start + PAGE_SIZE >= available.length;
    if (!nodeButtons.has(selected)) selected = null;
    selectNode(selected);
  }

  function selectNode(key) {
    selected = key;
    for (const [id, control] of nodeButtons) {
      control.setAttribute("aria-pressed", String(id === selected));
    }
    drawDetail();
    scheduleEdges();
  }

  function drawDetail() {
    detail.replaceChildren();
    const node = byId.get(selected);
    if (!node) {
      detail.append(element("p", "lia-graph-detail-empty", "Select a node to see its relationships and evidence."));
      return;
    }

    detail.append(
      element("p", "lia-graph-detail-kind", readable(node.kind)),
      element("h3", "lia-graph-detail-title", node.title || `Node #${node.id}`),
    );
    if (node.provenance && node.review_status) {
      detail.append(element("p", "lia-graph-detail-kind", readable(node.provenance) + " · " + readable(node.review_status)));
    }
    if (node.body) detail.append(element("p", "lia-graph-body", node.body));
    appendEvidence(detail, node.evidence, showEvidence);

    const connected = relations.filter(edge => String(edge.from_id) === selected || String(edge.to_id) === selected);
    detail.append(element("h4", "lia-graph-detail-section", "Relationships"));
    if (!connected.length) {
      detail.append(element("p", "lia-graph-detail-empty", "No relationships in this snapshot."));
      return;
    }

    const items = element("ul", "lia-graph-relations");
    for (const edge of connected) {
      const outgoing = String(edge.from_id) === selected;
      const otherId = outgoing ? edge.to_id : edge.from_id;
      const other = byId.get(String(otherId));
      const item = element("li", "lia-graph-relation");
      const name = other?.title || `Node #${otherId}`;
      const direction = outgoing ? "Outgoing" : "Incoming";
      const basis = edge.basis ? ` · ${readable(edge.basis)}` : "";
      const provenance = edge.provenance ? ` · ${readable(edge.provenance)}` : "";
      item.append(element("span", "lia-graph-relation-label", `${direction} · ${readable(edge.kind)}${basis}${provenance}`));
      item.append(other
        ? button("lia-graph-link", name, () => openNode(otherId))
        : element("span", "lia-graph-not-loaded", `${name} is outside this snapshot`));
      if (edge.note) item.append(element("p", "lia-graph-relation-note", edge.note));
      appendEvidence(item, edge.evidence, showEvidence);
      items.append(item);
    }
    detail.append(items);
  }

  function scheduleEdges() {
    window.cancelAnimationFrame(pendingFrame);
    pendingFrame = window.requestAnimationFrame(drawEdges);
  }

  function drawEdges() {
    const width = board.clientWidth;
    const height = board.clientHeight;
    const dpi = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * dpi);
    canvas.height = Math.round(height * dpi);
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const origin = canvas.getBoundingClientRect();
    const centers = new Map();
    for (const [id, control] of nodeButtons) {
      const rect = control.getBoundingClientRect();
      centers.set(id, {
        x: rect.left - origin.left + rect.width / 2,
        y: rect.top - origin.top + rect.height / 2,
        w: rect.width,
        h: rect.height,
      });
    }

    ctx.scale(dpi, dpi);
    const styles = window.getComputedStyle(section);
    const ink = styles.getPropertyValue("--muted").trim() || "#52696a";
    const accent = styles.getPropertyValue("--accent").trim() || "#127565";
    for (const edge of relations) {
      const from = String(edge.from_id);
      const to = String(edge.to_id);
      if (from === to || !centers.has(from) || !centers.has(to)) continue;

      const active = from === selected || to === selected;
      ctx.globalAlpha = active ? 0.95 : selected ? 0.22 : 0.62;
      drawEdge(ctx, centers.get(from), centers.get(to), active ? accent : ink, edge.basis === "inferred", active);
    }
  }
}
