import { icon } from "./icons.js";

function el(tag, className, ...children) {
  const node = document.createElement(tag);
  node.className = className;
  node.append(...children.flat().filter(child => child != null));
  return node;
}

function action(title, className, onClick, ...children) {
  const node = el("button", className, children);
  node.type = "button";
  node.title = title;
  node.setAttribute("aria-label", title);
  node.addEventListener("click", onClick);
  return node;
}

function assetType(kind) {
  switch (kind.toLowerCase().replace(/[\s_-]/g, "")) {
    case "ip": case "ipaddress": case "ipv4": case "ipv6": case "address": return "ip";
    case "dns": case "domain": case "domainname": case "fqdn": return "domain";
    case "user": case "account": case "username": case "identity": return "account";
    case "host": case "hostname": case "machine": case "computer": case "device": case "endpoint": return "host";
    default: return "asset";
  }
}

const basisNames = { observed: "Observed", inferred: "Inferred", co_occurrence: "Same record" };
const readable = value => value.replaceAll("_", " ");

// Keep typed identifiers and saved IDs distinct. A shared record is an undirected
// association, never a saved relation or a claim that two identifiers are aliases.
export function assetNetwork(saved, sample = null) {
  const nodes = (sample?.nodes ?? saved.entities).map(item => ({
    id: item.id, label: item.label ?? item.title, type: assetType(item.kind), kind: item.kind,
    evidence: item.evidence, item, edges: [], findings: [],
  }));
  const byId = new Map(nodes.map(node => [node.id, node]));
  const findings = new Map(saved.findings.map(item => [item.id, item]));
  const links = [];
  for (const row of sample?.links ?? saved.relations) {
    const a = byId.get(row.from_id ?? row.from);
    const b = byId.get(row.to_id ?? row.to);
    if (a && b) {
      const edge = { a, b, basis: row.basis ?? row.kind, row };
      links.push(edge);
      a.edges.push(edge);
      if (b !== a) b.edges.push(edge);
    } else if (!sample) {
      const finding = findings.get(a ? row.to_id : row.from_id);
      if ((a || b) && finding) (a || b).findings.push({ finding, row });
    }
  }
  nodes.sort((a, b) => b.edges.length - a.edges.length || b.evidence.length - a.evidence.length);
  return { nodes, links, sample };
}

function neighborhood(nodes, links, focus, max) {
  const selection = new Set([focus]);
  // Breadth first so that the visible subset stays connected on large cases.
  for (const node of selection) {
    if (selection.size >= max) break;
    for (const candidate of nodes) {
      if (selection.size >= max) break;
      if (node.edges.some(edge => edge.a === candidate || edge.b === candidate)) selection.add(candidate);
    }
  }
  for (const node of nodes) {
    if (selection.size >= max) break;
    selection.add(node);
  }
  return {
    nodes: [...selection],
    links: links.filter(({ a, b }) => selection.has(a) && selection.has(b)),
  };
}

// Small deterministic layouts keep labels readable across refreshes. Place the
// busiest identifier at the center and shorten edges between its neighbors.
function positions(nodes, links, width, height, small) {
  const n = nodes.length;
  const pad = Math.min(width * .18, small ? 84 : 126);
  const cx = width / 2, cy = height / 2 - 10;
  const rx = cx - pad, ry = Math.max(35, cy - (small ? 36 : 58));
  const slots = [[cx, cy]];
  if (n === 2) return [[cx - rx * .65, cy], [cx + rx * .65, cy]];
  if (n === 3) return [[cx, cy - ry * .65], [cx - rx * .65, cy + ry * .65], [cx + rx * .65, cy + ry * .65]];
  for (let i = 0; i < n - 1; i++) {
    const theta = i * Math.PI * 2 / (n - 1) + (n === 4 ? -Math.PI / 2 : 0);
    slots.push([cx + rx * Math.cos(theta), cy + ry * Math.sin(theta)]);
  }
  const pairs = links.map(({ a, b }) => [nodes.indexOf(a), nodes.indexOf(b)]);
  const cost = () => pairs.reduce((sum, [a, b]) => {
    const dx = slots[a][0] - slots[b][0], dy = slots[a][1] - slots[b][1];
    return sum + (dx / rx) ** 2 + (dy / ry) ** 2;
  }, 0);
  let score = cost();
  for (let pass = 0; pass < 3; pass++) {
    for (let i = 1; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        [slots[i], slots[j]] = [slots[j], slots[i]];
        const next = cost();
        if (next < score - .001) score = next;
        else [slots[i], slots[j]] = [slots[j], slots[i]];
      }
    }
  }
  return slots;
}

function connector(coords, edge, radius, parallel) {
  const [x, y] = coords.get(edge.a);
  const [endX, endY] = coords.get(edge.b);
  const ns = "http://www.w3.org/2000/svg";
  const path = document.createElementNS(ns, "path");
  const dx = endX - x, dy = endY - y;
  const length = Math.max(1, Math.hypot(dx, dy));
  // Route around unrelated nodes instead of drawing an apparent path through them.
  const crosses = [...coords.values()].some(([px, py]) => {
    const along = ((px - x) * dx + (py - y) * dy) / length;
    return along > 1 && along < length - 1
      && Math.abs((px - x) * dy - (py - y) * dx) / length < radius + 10;
  });
  const offset = crosses ? radius * 4 * (dx < 0 ? -1 : 1) : parallel ? radius * 2 : 0;
  const cx = (x + endX) / 2 + dy / length * offset;
  const cy = (y + endY) / 2 - dx / length * offset;
  const tangent = Math.max(1, Math.hypot(endX - cx, endY - cy));
  const ux = (endX - cx) / tangent, uy = (endY - cy) / tangent;
  const ex = endX - ux * (radius + 5), ey = endY - uy * (radius + 5);
  let d = "M " + [x, y] + " Q " + [cx, cy] + " " + [ex, ey];
  if (edge.a === edge.b) d = "M " + [x, y] + " c 72 -80 72 80 0 0";
  else if (edge.basis !== "co_occurrence") {
    d += " m " + [-ux * 7 + uy * 4, -uy * 7 - ux * 4] + " L " + [ex, ey]
      + " l " + [-ux * 7 - uy * 4, -uy * 7 + ux * 4];
  }
  path.setAttribute("d", d);
  path.setAttribute("class", "edge " + edge.basis);
  const title = document.createElementNS(ns, "title");
  title.textContent = [basisNames[edge.basis], edge.row.note || readable(edge.row.kind)].join(" · ");
  path.append(title);
  return path;
}

function legend(links) {
  const kinds = new Set(links.map(link => link.basis));
  return el("div", "map-legend", Object.keys(basisNames).filter(key => kinds.has(key)).map(key =>
    el("span", key, basisNames[key])));
}

function inspector(node, select, { showEvidence, openTimeline }) {
  function references(ids) {
    return el("div", "reference-list", ids.map(id =>
      action("Verify record E" + id, "reference", () => showEvidence(id), "E" + id)));
  }
  const type = node.type === "ip" ? "IP address" : readable(node.kind);
  const details = el("aside", "asset-detail",
    el("div", "asset-identity", el("div", "orb " + node.type, icon(node.type, 22)),
      el("div", "", el("span", "asset-type", type), el("h2", "", node.label))),
    action("Find this text in events", "quiet-button", () => openTimeline({ q: node.label }),
      icon("search", 15), "Search event text"),
    node.evidence.length ? el("section", "", el("h3", "", "Evidence"), references(node.evidence)) : null);
  const connections = el("section", "", el("h3", "", "Connections", el("span", "counter", node.edges.length)));
  if (!node.edges.length) connections.append(el("p", "hint", "No linked assets in this view."));
  for (const { a, b, basis, row } of node.edges) {
    const other = node === a ? b : a;
    const button = action("Inspect " + other.label, "neighbor", () => select(other),
      el("span", "asset-glyph " + other.type, icon(other.type, 17)),
      el("span", "", other.label), icon("chevron", 14));
    const context = basis === "co_occurrence" ? null :
      " · " + (row.note || readable(row.kind)) + (node === a ? " →" : " ←");
    connections.append(el("div", "asset-connection", button,
      el("div", "relation-label", el("span", basis, basisNames[basis]), context),
      references(row.evidence)));
  }
  details.append(connections);
  if (node.findings.length) {
    const linked = el("section", "", el("h3", "", "Linked findings"));
    for (const { finding, row } of node.findings) {
      const anchor = el("a", "", "F" + finding.id + " · " + finding.title);
      anchor.href = "#findings/" + finding.id;
      linked.append(el("div", "asset-connection", anchor, el("p", "hint",
        basisNames[row.basis] + " · " + readable(row.kind)), references(row.evidence)));
    }
    details.append(linked);
  }
  if (node.item.provenance) details.append(el("details", "", el("summary", "", "Saved details"),
    el("pre", "", JSON.stringify(node.item, null, 2))));
  return details;
}
function assetPicker(nodes, select) {
  const input = el("input", "");
  input.type = "search";
  input.placeholder = "Find an asset";
  input.setAttribute("aria-label", "Find an asset by name or type");
  const matches = el("div", "asset-results");
  const field = el("div", "asset-search", icon("search", 16), input, matches);
  function filter() {
    const query = input.value.toLowerCase().trim();
    const found = nodes.filter(node => (node.kind + " " + node.label).toLowerCase().includes(query));
    matches.replaceChildren(...found.map(node =>
      action("Select " + node.label, "neighbor", () => {
        input.value = "";
        input.focus();
        matches.hidden = true;
        select(node);
      }, el("span", "asset-glyph " + node.type, icon(node.type, 16)), el("span", "", node.label))));
    if (!found.length) matches.append(el("p", "empty", "No matching assets."));
    matches.hidden = false;
  }
  matches.hidden = true;
  input.addEventListener("input", filter);
  input.addEventListener("focus", filter);
  input.addEventListener("click", filter);
  field.addEventListener("keydown", event => {
    if (event.key === "Escape") {
      input.focus();
      matches.hidden = true;
    } else if (event.key === "Enter" && event.target === input) {
      matches.querySelector("button")?.click();
    }
  });
  field.addEventListener("focusout", event => {
    if (!field.contains(event.relatedTarget)) matches.hidden = true;
  });
  return field;
}

export function renderGraph(parent, network, options) {
  const { nodes, links, sample } = network;
  const { preview, focusId, truncated } = options;
  const map = el("div", "asset-map");
  const stage = el("div", "map-stage");
  const view = el("div", "map-window", stage);
  const totals = el("span", "map-count");
  const caption = el("div", "map-caption", legend(links), totals);
  const detail = el("div", "detail-slot");
  let selected = nodes.find(node => String(node.id) === focusId) ?? nodes[0];
  let visible;
  let scale = 1, x = 0, y = 0;
  let panning;
  let selection;
  const points = new Map();
  const paths = new Map();

  function move(zoom) {
    scale = Math.max(1, Math.min(3, zoom));
    const bound = (value, size) => Math.max(-size, Math.min(size, value));
    x = bound(x, view.clientWidth * (scale - 1) / 2);
    y = bound(y, view.clientHeight * (scale - 1) / 2);
    stage.style.transform = "translate(" + x + "px," + y + "px) scale(" + scale + ")";
    view.classList.toggle("zoomed", scale > 1);
  }

  function highlight(current) {
    const linked = new Set([current]);
    for (const [edge, path] of paths) {
      const active = edge.a === current || edge.b === current;
      if (active) { linked.add(edge.a); linked.add(edge.b); }
      path.classList.toggle("lit", active);
      path.classList.toggle("dim", !!current && !active);
    }
    for (const [node, point] of points) {
      point.classList.toggle("dim", !!current && !linked.has(node));
      point.classList.toggle("selected", node === selection);
    }
  }

  function select(node) {
    if (preview) {
      location.hash = "assets/" + node.id;
      return;
    }
    selected = selection = node;
    if (!points.has(node) || visible.nodes.length < nodes.length) draw();
    highlight(selected);
    detail.replaceChildren(inspector(selected, select, options));
    detail.scrollTop = 0;
    if (window.matchMedia("(max-width: 850px)").matches) {
      detail.scrollIntoView({ block: "start" });
    }
  }

  function draw() {
    const w = view.clientWidth, h = view.clientHeight;
    if (!w || !h || !selected) return;
    const small = preview || w < 680;
    visible = neighborhood(nodes, links, selected, w < 480 ? 5 : preview ? 7 : 9);
    const slots = positions(visible.nodes, visible.links, w, h, small);
    const coords = new Map(visible.nodes.map((node, i) => [node, slots[i]]));
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("width", w);
    svg.setAttribute("height", h);
    svg.setAttribute("aria-hidden", "true");
    points.clear();
    paths.clear();
    stage.replaceChildren(svg);
    for (const edge of visible.links) {
      const parallel = visible.links.some(other => edge.a === other.b && edge.b === other.a);
      const line = connector(coords, edge, small ? 20 : 26, parallel);
      paths.set(edge, line);
      svg.append(line);
    }
    for (const [node, [x, y]] of coords) {
      const point = action(node.label, "map-node " + node.type, () => select(node),
        el("span", "orb", icon(node.type, small ? 19 : 24)), el("span", "node-text", node.label));
      point.style.left = x + "px";
      point.style.top = y + "px";
      point.lastElementChild.style.maxWidth = Math.min(2 * Math.min(x, w - x) - 6, w * .30, small ? 165 : 218) + "px";
      point.addEventListener("mouseenter", () => highlight(node));
      point.addEventListener("mouseleave", () => highlight(selection));
      point.addEventListener("focus", () => highlight(node));
      point.addEventListener("blur", () => highlight(selection));
      stage.append(point);
      points.set(node, point);
    }
    stage.classList.toggle("small", small);
    totals.textContent = (visible.nodes.length === nodes.length ? "" : visible.nodes.length + " of ")
      + nodes.length + (nodes.length === 1 ? " asset" : " assets") + " · " + visible.links.length
      + (visible.links.length === 1 ? " link" : " links") + (truncated ? " · Limited" : "");
    highlight(selection);
    move(1);
  }

  if (!preview) {
    const bar = el("div", "map-toolbar", nodes.length ? assetPicker(nodes, select) : null);
    const modes = el("nav", "switch");
    modes.setAttribute("aria-label", "Asset source");
    for (const [name, route, active] of [["Saved", "saved", !sample], ["Record sample", "sample", sample]]) {
      const link = el("a", "", name);
      link.href = "#assets/" + route;
      if (active) link.setAttribute("aria-current", "page");
      modes.append(link);
    }
    bar.append(modes);
    map.append(bar);
    if (sample) {
      const scope = [sample.partial ? "Partial sample" : "Record sample",
        sample.examined + " verified", sample.skipped ? sample.skipped + " skipped" : null].filter(Boolean);
      map.append(el("p", "map-notice", scope.join(" · ") + ". Links indicate co-occurrence only. " + sample.scope));
    } else if (truncated) {
      map.append(el("p", "map-notice", "Limited to the latest saved assets, relations and findings. Some links may be missing."));
    }
    if (nodes.length) {
      view.append(el("div", "map-controls",
        action("Zoom in", "icon-button", () => move(scale + .25), icon("plus", 17)),
        action("Zoom out", "icon-button", () => move(scale - .25), icon("minus", 17)),
        action("Fit to view", "icon-button", () => move(1), icon("expand", 16))));
      view.addEventListener("pointerdown", event => {
        if (scale === 1 || event.target.closest("button")) return;
        panning = [event.clientX - x, event.clientY - y];
        view.setPointerCapture(event.pointerId);
      });
      view.addEventListener("pointermove", event => {
        if (!panning) return;
        x = event.clientX - panning[0];
        y = event.clientY - panning[1];
        move(scale);
      });
      view.addEventListener("lostpointercapture", () => { panning = undefined; });
      selection = selected;
      detail.append(inspector(selected, select, options));
    }
  }
  if (!nodes.length) {
    map.append(el("p", "empty", sample
      ? "No supported identifiers found in the verified sample. Check the source records in Events."
      : "No saved assets yet. Open Record sample to inspect identifiers in verified events."));
    parent.append(map);
    return;
  }
  map.append(view, caption);
  parent.append(map);
  if (!preview) parent.append(detail);
  const observer = new ResizeObserver(draw);
  observer.observe(view);
  return () => observer.disconnect();
}
