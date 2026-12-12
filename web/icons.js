// Fixed stroke paths only. Labels and all case data stay in text nodes.
const paths = {
  assets: "M15 5a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM9 18a3 3 0 1 1-6 0 3 3 0 1 1 6 0Zm12 0a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM10.6 7.7l-3.2 7M13.4 7.7l3.2 7M9 18h6",
  folder: "M2 6a2 2 0 0 1 2-2h5l3 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2z",
  refresh: "M21 10a9 9 0 0 0-16-4L3 9m0-6v6h6M3 14a9 9 0 0 0 16 4l2-3m0 6v-6h-6",
  power: "M12 2v10M6 5.3a9 9 0 1 0 12 0",
  history: "M3 4v6h6M3.3 10a9 9 0 1 1 0 5M12 7v5l3 2",
  arrow: "M3 12h18m-7-7 7 7-7 7",
  chevron: "m9 6 6 6-6 6",
  close: "M5 5l14 14M5 19 19 5",
  layers: "m2 7 10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5",
  filter: "M3 4h18l-7 9v6l-4 2v-8Z",
  columns: "M3 4h18v16H3zM9 4v16m6-16v16",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6",
  eye: "M2 12q10-16 20 0-10 16-20 0Zm13 0a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z",
  expand: "M4 10V4h6m4 0h6v6m0 4v6h-6m-4 0H4v-6",
  ip: "M9 3h6v6H9zM3 15h6v6H3zM15 15h6v6h-6zM12 9v3m-6 3v-3h12v3",
  domain: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2c-6 5-6 15 0 20 6-5 6-15 0-20Z",
  account: "M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0ZM4.5 21v-2a5 5 0 0 1 5-5h5a5 5 0 0 1 5 5v2z",
  host: "M3 4h18v13H3zM12 17v4m-5 0h10",
  asset: "m3 7 9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5M12 12v10",
  plus: "M4 12h16M12 4v16",
  minus: "M4 12h16",
};

export function icon(name, size = 18) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  for (const [key, value] of Object.entries({
    "aria-hidden": true, width: size, height: size, viewBox: "0 0 24 24",
    fill: "none", stroke: "currentColor", "stroke-width": 1.75,
    "stroke-linecap": "round", "stroke-linejoin": "round",
  })) svg.setAttribute(key, value);
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", paths[name] || paths.asset);
  svg.append(path);
  return svg;
}
