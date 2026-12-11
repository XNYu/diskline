"use strict";
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const GiB = 2 ** 30;
const WINDOWS = { "1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400 };
// Folder colours: oklch(66% .1 h) at hues kept clear of lime, which only ever means free space.
const PALETTE = ["#60a474", "#30a4aa", "#b98749", "#c77b68", "#8c89cd", "#5a98cb", "#b57baf", "#c87979", "#3ca694", "#7491d0"];
const TITLES = { overview: "Overview", space: "Space", changes: "Changes", rules: "Cleanup", agent: "Agent" };
const state = {
  view: "overview",
  hours: 24,
  mode: "interval",
  path: "/",
  spaceWindow: "24h",
  changeWindow: "24h",
  sessWindow: "24h",
  home: null,
  colors: new Map(),
  pendingDetail: null,
  picked: new Map(),
  scanning: false,
  ledgerOpen: false,
  spaceFilter: null,
  categories: null,
  platform: null,
  volumeName: "Data volume",
};
let rulesData, editing, reviewing, messageTimer;
const charts = new Map();
const requests = {};

/* ---------- helpers ---------- */
function el(tag, cls, content) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (content !== undefined && content !== null) node.textContent = content;
  return node;
}
function svg(tag, attrs = {}) {
  const node = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
}
function icon(paths) {
  const s = svg("svg", { viewBox: "0 0 20 20", "aria-hidden": "true" });
  for (const d of paths) s.append(svg("path", { d }));
  return s;
}
const ICONS = {
  folder: ["M3 6.5a1.5 1.5 0 0 1 1.5-1.5h3l1.5 2h6.5A1.5 1.5 0 0 1 17 8.5v6a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 3 14.5z"],
  file: ["M6 3h5l4 4v9a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z", "M11 3v4h4"],
  lock: ["M6 9V7a4 4 0 0 1 8 0v2", "M5 9h10v8H5z"],
  unseen: ["M2.5 10s2.8-4.5 7.5-4.5 7.5 4.5 7.5 4.5-2.8 4.5-7.5 4.5-7.5-4.5-7.5-4.5z", "M4 4l12 12"],
  disk: ["M3 11h14v4a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z", "M3 11l2.2-6h9.6l2.2 6", "M13.5 13.5h.5"],
  play: ["M7 5.2v9.6l7.5-4.8z"],
};
/* ---------- certainty ---------- */
// How sure a number is: a glyph per row, the basis on hover.
const SURE = { measured: "Measured", likely: "Likely", estimate: "Estimate", unknown: "Cause unknown" };
function sureGlyph(level) {
  const s = svg("svg", { viewBox: "0 0 12 12", "aria-hidden": "true" });
  if (level === "measured") s.append(svg("circle", { cx: 6, cy: 6, r: 4.5, class: "solid" }));
  else if (level === "likely") s.append(svg("circle", { cx: 6, cy: 6, r: 4, class: "ring" }), svg("path", { d: "M6 2a4 4 0 0 0 0 8z", class: "solid" }));
  else if (level === "estimate") s.append(svg("circle", { cx: 6, cy: 6, r: 4, class: "ring dashed" }));
  else {
    s.append(svg("circle", { cx: 6, cy: 6, r: 5.5, class: "lime" }));
    const q = svg("text", { x: 6, y: 9.2, "text-anchor": "middle" });
    q.textContent = "?";
    s.append(q);
  }
  return s;
}
function sure(entry) {
  const level = entry?.certainty;
  if (!SURE[level]) return document.createTextNode("");
  const mark = el("span", `sure ${level}`);
  mark.append(sureGlyph(level));
  const text = entry.basis ? `${SURE[level]} · ${entry.basis}` : SURE[level];
  mark.title = text;
  mark.setAttribute("role", "img");
  mark.setAttribute("aria-label", text);
  return mark;
}
function sureLegend() {
  const host = el("div", "sure-legend");
  for (const [level, label] of Object.entries(SURE)) {
    const item = el("span", `sure ${level}`);
    item.append(sureGlyph(level));
    host.append(item, el("span", null, label));
  }
  host.title = "How sure each number is. Hover a row for what Diskline saw.";
  return host;
}
function bytes(value, signed = false) {
  if (value === null || value === undefined) return "—";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0,
    n = Math.abs(value);
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  const digits = i < 2 ? 0 : n >= 100 ? 0 : 1;
  const sign = value < 0 ? "−" : signed && value > 0 ? "+" : "";
  return `${sign}${n.toLocaleString("en-US", { maximumFractionDigits: digits })} ${units[i]}`;
}
// Size as listed and ranked: attributed (each block on disk once), or bytes
// (du) for rows recorded before attributed sizes, until a full scan.
function sized(entry) {
  return entry?.attributed_bytes ?? entry?.bytes ?? null;
}
// "Size 1.2 GiB · du 2.4 GiB · frees 300 MiB" for tooltips.
function sizeLine(entry) {
  return `Size ${bytes(sized(entry))} · du ${bytes(entry.bytes)} · frees ${bytes(entry.exclusive_bytes)}`;
}
function count(n) {
  if (n === null || n === undefined) return "—";
  return n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1e4 ? `${Math.round(n / 1e3)}K` : n.toLocaleString("en-US");
}
// "1 file", "81 files".
function counted(n, word) {
  return `${count(n)} ${n === 1 ? word : `${word}s`}`;
}
function timeLabel(ts, withDate = true) {
  return new Intl.DateTimeFormat("en-US", {
    ...(withDate ? { month: "short", day: "numeric" } : {}),
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  }).format(ts * 1000);
}
function ago(ts) {
  const s = Date.now() / 1000 - ts;
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} hr ago`;
  return timeLabel(ts);
}
function volumeLabel() {
  return state.diskName || state.volumeName.charAt(0).toUpperCase() + state.volumeName.slice(1);
}
// The breadcrumb root and "/": the volume's own name ("Macintosh HD") once the
// summary has it, else "Data volume" ("Home file system" on Linux).
function disp(path) {
  const home = state.home;
  if (path === "/") return volumeLabel();
  if (home && path === home) return "~";
  if (home && path.startsWith(home + "/")) return "~" + path.slice(home.length);
  return path;
}
// A row's name: the last part of its path, Home for the home folder (its
// subtitle, from whereOf(), is ~).
function base(path) {
  if (path === "/") return volumeLabel();
  if (state.home && path === state.home) return "Home";
  return path.slice(path.lastIndexOf("/") + 1);
}
// A row's subtitle: where it is, or ~ for Home itself.
function whereOf(path) {
  if (state.home && path === state.home) return "~";
  return disp(dirOf(path));
}
// Short sizes for badges: whole units from 10 up ("+15 GiB").
function bytesShort(value, signed = false) {
  const text = bytes(value, signed);
  const [n, unit] = text.split(" ");
  return unit && Math.abs(parseFloat(n.replace(/[−+]/, ""))) >= 10 ? `${n.replace(/\.\d+$/, "")} ${unit}` : text;
}
// The top-level folder that holds the home folder: /Users on a Mac, the home's
// mount on Linux (e.g. /local when home is /local/home/me).
function holdsHome(child, home) {
  return state.platform === "linux" ? home.startsWith(child.path + "/") : child.path === dirOf(home);
}
function dirOf(path) {
  const i = path.lastIndexOf("/");
  return i <= 0 ? "/" : path.slice(0, i);
}
// bound: the start had only du, so the change is at most this (paired in space.py).
function chip(delta, isNew, kind, bound) {
  if (kind === "gone") return el("span", "chip shrink", "Deleted");
  if (isNew) return el("span", "chip new", `New ${bytes(delta)}`);
  if (delta === null || delta === undefined) return el("span", "chip flat", "—");
  if (Math.abs(delta) < 2 ** 20) return el("span", "chip flat", "≈ 0");
  return el("span", `chip ${delta > 0 ? "grow" : "shrink"}`, `${bound ? "≤ " : ""}${bytes(delta, true)}`);
}
function mix(hex, amount) {
  const n = parseInt(hex.slice(1), 16);
  const c = [n >> 16, (n >> 8) & 255, n & 255].map((v) => Math.round(v + (255 - v) * amount));
  return `rgb(${c.join(",")})`;
}
function notice(message) {
  clearTimeout(messageTimer);
  $("message").textContent = message;
  $("message").hidden = false;
  messageTimer = setTimeout(() => ($("message").hidden = true), 8000);
}
async function work(button, handler) {
  if (button) button.disabled = true;
  try {
    await handler();
  } catch (error) {
    notice(error.message);
  } finally {
    if (button) button.disabled = false;
  }
}
async function api(path, payload) {
  const response = await fetch(
    path,
    payload === undefined
      ? {}
      : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) },
  );
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || `Request failed (${response.status})`);
  return result;
}
async function latest(key, path) {
  const id = (requests[key] = (requests[key] || 0) + 1);
  const data = await api(path);
  return id === requests[key] ? data : null;
}
function pressed(group, attr, value) {
  for (const b of $(group).querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset[attr] === String(value)));
}
function empty(message) {
  return el("div", "empty", message);
}

/* ---------- theme ---------- */
// System, light or dark, saved in this browser and set as data-theme on <html>
// (absent for system, so tokens.css follows the system).
const THEMES = ["system", "light", "dark"];
function savedTheme() {
  try {
    const theme = localStorage.getItem("diskline-theme");
    return THEMES.includes(theme) ? theme : "system";
  } catch {
    return "system";
  }
}
function applyTheme(theme) {
  const root = document.documentElement;
  if (theme === "system") delete root.dataset.theme;
  else root.dataset.theme = theme;
  for (const b of $("theme").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset.themeChoice === theme));
}
function chooseTheme(theme) {
  try {
    localStorage.setItem("diskline-theme", theme);
  } catch {
    // Private windows may refuse storage; the theme still applies until reload.
  }
  applyTheme(theme);
}
applyTheme(savedTheme());
for (const b of $("theme").querySelectorAll("button")) b.onclick = () => chooseTheme(b.dataset.themeChoice);

/* ---------- labels ---------- */
// Label and note text can come from agents: it only ever goes into text nodes
// and plain attributes (el, textContent, title), never into HTML.
const SOURCES = { builtin: ["Built-in", "◇"], user: ["You", "●"], agent: ["Agent", "✦"] };
const CATEGORY_NAMES = { ai: "AI", unlabeled: "Unlabeled", "agent-work": "Agent work" };
function categoryName(key) {
  return CATEGORY_NAMES[key] || key.charAt(0).toUpperCase() + key.slice(1);
}
function sourceOf(entry) {
  return SOURCES[entry.label_source || entry.source] || SOURCES.builtin;
}
// A compact label: source mark, label and category, with the note in the tooltip.
function labelTag(entry) {
  const source = entry.label_source || entry.source || "builtin";
  const [who, mark] = sourceOf(entry);
  const tag = el("span", `tag owner label-tag ${source}`);
  const glyph = el("span", "who", mark);
  glyph.setAttribute("aria-hidden", "true");
  tag.append(glyph, el("span", "text", entry.label));
  if (entry.category) tag.append(el("span", "cat", entry.category));
  tag.title = [entry.label, entry.category && categoryName(entry.category), `${who} label`, entry.note].filter(Boolean).join(" · ");
  tag.setAttribute("aria-label", `${entry.label}, ${entry.category}, ${who.toLowerCase()} label`);
  return tag;
}
// The label keeps its words; the path next to it gives way first.
function withLabel(row, entry) {
  if (!entry.label) return row;
  const sub = row.querySelector(".sub"),
    where = el("span", "where", sub.textContent);
  sub.replaceChildren(labelTag(entry), where);
  sub.classList.add("labelled");
  return row;
}
// Chips for the categories present, then Unlabeled; the pressed one filters.
// All counts every row, synthetic change rows too, which no category holds.
function filterChips(host, counts, current, choose, all) {
  const keys = Object.keys(counts || {}).filter((k) => k !== "unlabeled");
  host.hidden = !keys.length && !current;
  if (host.hidden) return host.replaceChildren();
  const chip = (key, text, n) => {
    const b = el("button", "filter");
    b.type = "button";
    b.setAttribute("aria-pressed", String(current === key));
    b.append(el("span", null, text));
    if (n !== undefined) b.append(el("span", "n", count(n)));
    b.onclick = () => choose(current === key ? null : key);
    return b;
  };
  const total = all ?? Object.values(counts || {}).reduce((a, c) => a + c.count, 0);
  const legend = el("span", "legend-who hint");
  for (const [who, mark] of Object.values(SOURCES)) {
    const item = el("span", null, who);
    const glyph = el("span", "who", mark);
    glyph.setAttribute("aria-hidden", "true");
    item.prepend(glyph);
    legend.append(item);
  }
  host.replaceChildren(
    chip(null, "All", total),
    ...keys.sort((a, b) => counts[b].bytes - counts[a].bytes).map((k) => chip(k, categoryName(k), counts[k].count)),
    chip("unlabeled", "Unlabeled", counts?.unlabeled?.count || 0),
    legend,
  );
}
async function categories() {
  if (!state.categories) state.categories = (await api("/api/labels?source=user")).categories;
  return state.categories;
}

/* ---------- charts ---------- */
function stepAt(series, ts) {
  let value = null;
  for (const [t, v] of series) {
    if (t > ts) break;
    value = v;
  }
  return value;
}
function spark(series, start, end) {
  const s = svg("svg", { class: "spark", viewBox: "0 0 88 26", "aria-hidden": "true" });
  if (!series || !series.length) return s;
  const pts = series.filter(([t]) => t <= end);
  const values = pts.map((p) => p[1]);
  const low = Math.min(...values),
    high = Math.max(...values);
  const x = (t) => 2 + (84 * (Math.max(t, start) - start)) / (end - start || 1);
  const y = (v) => (high === low ? 13 : 23 - (20 * (v - low)) / (high - low));
  let d = `M${x(pts[0][0]).toFixed(1)},${y(pts[0][1]).toFixed(1)}`;
  for (let i = 1; i < pts.length; i++) d += `H${x(pts[i][0]).toFixed(1)}V${y(pts[i][1]).toFixed(1)}`;
  d += `H86`;
  const delta = pts.at(-1)[1] - pts[0][1];
  const color = Math.abs(delta) < 2 ** 20 ? "#9aa39c" : delta > 0 ? "var(--grow)" : "var(--shrink)";
  s.append(svg("path", { d, stroke: color }));
  return s;
}
const UNIT_NAME = { [2 ** 30]: "GiB", [2 ** 20]: "MiB" };
function lineChart(host, series, { start, end, step = false, gap = null, color = "#4f7a3e", unit = GiB }) {
  if (!charts.has(host)) chartSizes.observe(host);
  charts.set(host, () => lineChart(host, series, { start, end, step, gap, color, unit }));
  host.replaceChildren();
  if (!series.length) {
    host.append(empty("Waiting for data"));
    return;
  }
  const width = host.clientWidth,
    height = host.clientHeight;
  if (!width) return;
  const values = series.map((p) => p[1]);
  let low = Math.min(...values),
    high = Math.max(...values);
  const pad = Math.max((high - low) * 0.18, 8 * 2 ** 20);
  low = Math.max(0, low - pad);
  high += pad;
  const L = 52,
    R = width - 8,
    T = 8,
    B = height - 22;
  const x = (t) => L + ((R - L) * (t - start)) / (end - start || 1);
  const y = (v) => B - ((B - T) * (v - low)) / (high - low || 1);
  const root = svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "img" });
  const span = (high - low) / unit;
  const digits = span < 0.05 ? 3 : span < 0.5 ? 2 : span < 5 ? 1 : 0;
  for (let i = 0; i < 3; i++) {
    const v = low + ((high - low) * i) / 2,
      at = y(v);
    root.append(svg("line", { x1: L, x2: R, y1: at, y2: at, class: "grid-line" }));
    const label = svg("text", { x: L - 8, y: at + 3, "text-anchor": "end", class: "axis" });
    label.textContent = (v / unit).toFixed(digits) + (i === 2 ? ` ${UNIT_NAME[unit] || ""}` : "");
    root.append(label);
  }
  for (const [t, anchor] of [
    [start, "start"],
    [end, "end"],
  ]) {
    const label = svg("text", { x: x(t), y: height - 4, "text-anchor": anchor, class: "axis" });
    label.textContent = timeLabel(t);
    root.append(label);
  }
  let d = "",
    area = "",
    prev = null;
  const pts = series.filter(([t]) => t <= end);
  pts.forEach(([t, v], i) => {
    const px = x(Math.max(t, start)),
      py = y(v);
    if (!i || (gap && t - prev[0] > gap)) {
      if (area) area += `V${B}Z`;
      d += `M${px},${py}`;
      area += `M${px},${B}V${py}`;
    } else if (step) {
      d += `H${px}V${py}`;
      area += `H${px}V${py}`;
    } else {
      d += `L${px},${py}`;
      area += `L${px},${py}`;
    }
    prev = [t, v];
  });
  if (step) {
    d += `H${R}`;
    area += `H${R}`;
  }
  area += `V${B}Z`;
  root.append(svg("path", { d: area, fill: color, opacity: 0.12 }));
  root.append(svg("path", { d, fill: "none", stroke: color, "stroke-width": 2, "stroke-linejoin": "round" }));
  const last = pts.at(-1);
  root.append(svg("circle", { cx: step ? R : x(last[0]), cy: y(last[1]), r: 3.5, fill: color }));
  const cursor = svg("line", { y1: T, y2: B, stroke: "#9aa39c", "stroke-width": 1, visibility: "hidden" });
  root.append(cursor);
  host.append(root);
  const tip = el("div", "chart-tip");
  tip.hidden = true;
  host.append(tip);
  root.onpointermove = (e) => {
    const rect = root.getBoundingClientRect();
    const t = start + ((e.clientX - rect.left - L) / (R - L)) * (end - start);
    if (t < start || t > end) return;
    const v = step ? stepAt(pts, t) : pts.reduce((a, b) => (Math.abs(a[0] - t) < Math.abs(b[0] - t) ? a : b))[1];
    if (v === null) return;
    const px = x(t);
    cursor.setAttribute("x1", px);
    cursor.setAttribute("x2", px);
    cursor.setAttribute("visibility", "visible");
    tip.hidden = false;
    tip.style.left = `${Math.min(Math.max(px, 70), width - 70)}px`;
    tip.textContent = `${timeLabel(t)} · ${bytes(v)}`;
  };
  root.onpointerleave = () => {
    tip.hidden = true;
    cursor.setAttribute("visibility", "hidden");
  };
}
// A chart redraws when its own box changes, e.g. when the panel beside it fills in.
const chartSizes = new ResizeObserver((entries) => {
  for (const entry of entries) charts.get(entry.target)?.();
});
chartSizes.observe(document.body);
let resizeTimer;
window.addEventListener("resize", () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => {
    for (const [host, draw] of charts) if (host.isConnected && host.offsetParent) draw();
  }, 120);
});

/* ---------- free space charts ---------- */
// Where free space heads: the forecast's pace from the last sample, and the
// middle half of its daily paces as a cone. Only while free space is falling.
function forecastLine(forecast) {
  if (!forecast?.falling || !forecast.bytes_per_day) return null;
  const daily = [...(forecast.daily_bytes_per_day || [])].sort((a, b) => a - b);
  const q = (f) => daily[Math.min(daily.length - 1, Math.max(0, Math.round(f * (daily.length - 1))))];
  const pace = forecast.bytes_per_day;
  const slow = daily.length > 2 ? Math.max(0, Math.min(pace, q(0.25))) : pace;
  const fast = daily.length > 2 ? Math.max(pace, q(0.75)) : pace;
  return { pace: pace / 86400, slow: slow / 86400, fast: fast / 86400, reserve: forecast.reserve, low: forecast.confidence !== "high" };
}
function observeChart(host, draw) {
  if (!charts.has(host)) chartSizes.observe(host);
  charts.set(host, draw);
}
// Time ticks for a chart from start to end: hours for a day or less (the date
// at midnight), days for a week, every few days for a month.
function timeTicks(start, end, room) {
  const span = end - start;
  const H = 3600,
    D = 86400;
  const steps = [H / 4, H / 2, H, 2 * H, 3 * H, 6 * H, 12 * H, D, 2 * D, 3 * D, 7 * D, 14 * D];
  const fit = Math.max(2, Math.floor(room / 64));
  const step = steps.find((s) => span / s <= fit) || 14 * D;
  const ticks = [];
  // Local midnight anchors the ticks, so days start at 00:00.
  const first = new Date(start * 1000);
  first.setHours(0, 0, 0, 0);
  for (let t = first / 1000; t <= end; t += step) {
    // Hours count from local midnight even across a DST change.
    const at = step < D ? t : new Date(new Date(t * 1000).setHours(0, 0, 0, 0)) / 1000;
    if (at < start) continue;
    const d = new Date(at * 1000);
    const midnight = d.getHours() === 0 && d.getMinutes() === 0;
    const text = midnight ? new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric" }).format(d) : timeLabel(at, false);
    ticks.push([at, text]);
  }
  return ticks;
}
// Free space over the chosen window, the reserve line, and the forecast ahead.
function freeChart(host, trend, forecast, { start, end }) {
  observeChart(host, () => freeChart(host, trend, forecast, { start, end }));
  host.replaceChildren();
  if (!trend.length) return host.append(empty("Waiting for data"));
  const width = host.clientWidth,
    height = host.clientHeight;
  if (!width) return;
  const f = forecastLine(forecast);
  const ahead = (end - start) / 6;
  const pts = trend.filter((p) => p.ts <= end);
  const last = pts.at(-1);
  const values = pts.map((p) => p.free);
  if (f) values.push(last.free - f.fast * ahead, last.free - f.slow * ahead);
  let low = Math.min(...values),
    high = Math.max(...values);
  // The reserve shows when it is near what the chart already covers.
  const reserve = forecast?.reserve;
  const showReserve = reserve && reserve >= low - (high - low) * 0.6;
  if (showReserve) low = Math.min(low, reserve);
  const pad = Math.max((high - low) * 0.14, 8 * 2 ** 20);
  low = Math.max(0, low - pad);
  high += pad;
  const L = 52,
    R = width - 8,
    T = 10,
    B = height - 22;
  const tEnd = f ? end + ahead : end;
  const x = (t) => L + ((R - L) * (Math.max(t, start) - start)) / (tEnd - start || 1);
  const y = (v) => B - ((B - T) * (v - low)) / (high - low || 1);
  const root = svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", class: "free-chart" });
  root.setAttribute("aria-label", `Free space ${bytes(last.free)}${f ? `, falling ${bytes(f.pace * 86400)} a day` : ""}`);
  const unit = high - low > 4 * GiB ? GiB : 2 ** 20;
  for (let i = 0; i < 4; i++) {
    const v = low + ((high - low) * i) / 3,
      at = y(v);
    root.append(svg("line", { x1: L, x2: R, y1: at, y2: at, class: "grid-line" }));
    const label = svg("text", { x: L - 8, y: at + 3, "text-anchor": "end", class: "axis" });
    label.textContent = `${(v / unit).toFixed(unit === GiB && high - low < 12 * GiB ? 1 : 0)} ${UNIT_NAME[unit]}`;
    root.append(label);
  }
  if (showReserve) {
    const ry = y(reserve);
    root.append(svg("rect", { x: L, y: ry, width: R - L, height: Math.max(0, B - ry), class: "fc-below" }));
    root.append(svg("line", { x1: L, x2: R, y1: ry, y2: ry, class: "fc-reserve" }));
    const label = svg("text", { x: R - 4, y: ry - 5, "text-anchor": "end", class: "axis fc-reserve-label" });
    label.textContent = `reserve ${bytes(reserve)}`;
    root.append(label);
  }
  // Gaps (the sampler was off) break the line: longer than three usual steps, at least 8 minutes.
  const steps = pts.slice(1).map((p, i) => p.ts - pts[i].ts).sort((a, b) => a - b);
  const gap = Math.max(480, 3 * (steps[Math.floor(steps.length / 2)] || 0));
  let d = "",
    area = "",
    bridge = "",
    prev = null;
  for (const p of pts) {
    const px = x(p.ts),
      py = y(p.free);
    if (!prev || p.ts - prev.ts > gap) {
      if (area) {
        area += `L${x(prev.ts)},${B}Z`;
        bridge += `M${x(prev.ts)},${y(prev.free)}L${px},${py}`;
      }
      d += `M${px},${py}`;
      area += `M${px},${B}L${px},${py}`;
    } else {
      d += `L${px},${py}`;
      area += `L${px},${py}`;
    }
    prev = p;
  }
  area += `L${x(prev.ts)},${B}Z`;
  root.append(svg("path", { d: area, class: "fc-area" }));
  // No samples (asleep, service stopped): a dashed line across, no fill.
  if (bridge) root.append(svg("path", { d: bridge, class: "fc-gap" }));
  root.append(svg("path", { d, class: "fc-line" }));
  const ex = x(last.ts),
    ey = y(last.free);
  if (f) {
    const tx = x(tEnd);
    root.append(
      svg("path", { d: `M${ex},${ey}L${tx},${y(last.free - f.slow * ahead)}L${tx},${y(last.free - f.fast * ahead)}Z`, class: "fc-cone" }),
      // Low confidence: a dotted line.
      svg("path", { d: `M${ex},${ey}L${tx},${y(last.free - f.pace * ahead)}`, class: `fc-ahead${f.low ? " low" : ""}` }),
    );
  }
  root.append(svg("circle", { cx: ex, cy: ey, r: 3.5, class: "fc-dot" }));
  // Dates and hours along the bottom, clear of the edges and of "now".
  const nowX = x(end);
  const ticks = timeTicks(start, end, nowX - L).filter(([t]) => x(t) > L + 18 && x(t) < nowX - (f ? 30 : 18));
  const labels = [...ticks.map(([t, text]) => [t, "middle", text]), [end, f ? "middle" : "end", "now"]];
  if (f) labels.push([tEnd, "end", `+${ahead >= 86400 ? `${Math.round(ahead / 86400)} d` : `${Math.round(ahead / 3600)} h`}`]);
  for (const [t, anchor, text] of labels) {
    const label = svg("text", { x: x(t), y: height - 4, "text-anchor": anchor, class: "axis" });
    label.textContent = text;
    root.append(label);
    if (anchor === "middle" && t < end) root.append(svg("line", { x1: x(t), x2: x(t), y1: B, y2: B + 3, class: "tick" }));
  }
  const cursor = svg("line", { y1: T, y2: B, class: "fc-cursor", visibility: "hidden" });
  root.append(cursor);
  host.append(root);
  const tip = el("div", "chart-tip");
  tip.hidden = true;
  host.append(tip);
  root.onpointermove = (e) => {
    const rect = root.getBoundingClientRect();
    const t = start + ((e.clientX - rect.left - L) / (R - L)) * (tEnd - start);
    if (t < start || t > tEnd) return;
    const px = x(t);
    let text;
    if (t <= last.ts) {
      const near = pts.reduce((a, b) => (Math.abs(a.ts - t) < Math.abs(b.ts - t) ? a : b));
      text = `${timeLabel(near.ts)} · ${bytes(near.free)} free`;
    } else if (f) text = `${timeLabel(t)} · ~${bytes(Math.max(0, last.free - f.pace * (t - last.ts)))} free (forecast${f.low ? ", low confidence" : ""})`;
    else return;
    cursor.setAttribute("x1", px);
    cursor.setAttribute("x2", px);
    cursor.setAttribute("visibility", "visible");
    tip.hidden = false;
    tip.style.left = `${Math.min(Math.max(px, 90), width - 90)}px`;
    tip.textContent = text;
  };
  root.onpointerleave = () => {
    tip.hidden = true;
    cursor.setAttribute("visibility", "hidden");
  };
}

/* ---------- status ---------- */
function scanStatus(scan) {
  if (!scan) return;
  state.home = scan.home;
  if (scan.platform && scan.platform !== state.platform) platformView(scan);
  const progress = scan.progress;
  state.scanning = !!progress;
  // The bar shows only while a scan runs.
  const meter = $("scan-meter");
  $("scan-meter-box").hidden = !progress;
  if (progress) {
    const total = scan.last_full ? scan.last_full.files : null;
    $("scan-label").textContent = `${progress.kind === "full" ? "Full scan" : "Incremental scan"} · ${counted(progress.files, "file")}`;
    meter.style.width = total ? `${Math.min(98, (100 * progress.files) / total)}%` : "30%";
  } else if (scan.last && scan.last.status === "ok") {
    $("scan-label").textContent = `Scanned ${ago(scan.last.finished)}`;
    $("scan-label").title = `${counted(scan.recorded, "item")} recorded`;
  } else {
    $("scan-label").textContent = scan.last ? "Scan failed, retrying later" : "Waiting for the first scan";
  }
}
// Linux has no Full Disk Access, consent prompts or notifications; the texts say so.
function platformView(scan) {
  state.platform = scan.platform;
  state.volumeName = scan.volume_name || state.volumeName;
  $("crumb-root").textContent = volumeLabel();
  if (state.platform !== "linux") return;
  $("alert-hint").textContent = "Recorded and shown here; Linux sends no notifications · 0 turns a check off";
  $("edit-form").elements.root.placeholder = "~/.cache/AppName";
  // No clones on Linux: Size is du, and only hard links make Frees smaller.
  $("size-head").title = "Allocated blocks, each counted once: a hard-linked file is split between its links, so sizes add up";
  $("menubar-panel").hidden = true;
  SYNTHETIC_SUB.unseen = "Unreadable folders, open files…";
  SIZES.splice(0, SIZES.length, ...LINUX_SIZES);
}
async function knowPlatform() {
  if (!state.platform) scanStatus((await api("/api/status")).scan);
}
// The header says when free space was last sampled, and marks it stale.
function liveStatus(summary) {
  if (summary.volume_name && summary.volume_name !== state.diskName) {
    state.diskName = summary.volume_name;
    $("crumb-root").textContent = volumeLabel();
  }
  const sample = summary.current;
  const stale = !sample || Date.now() / 1000 - sample.ts > summary.interval_seconds * 2;
  $("dot").hidden = !stale;
  $("sample-time").textContent = !sample ? "Waiting for a sample" : `Sampled ${timeLabel(sample.ts, false)}${stale ? " · stale" : ""}`;
  $("sampled").title = !sample ? "" : stale ? `No sample since ${timeLabel(sample.ts)}: the collector may be stopped` : `Free space sampled every ${Math.round(summary.interval_seconds / 60)} min`;
  navNet(summary.free_day);
}
async function refreshStatus() {
  const data = await api("/api/status");
  liveStatus(data.summary);
  failingBadge(data.failing);
  const was = state.scanning;
  scanStatus(data.scan);
  if (was && !state.scanning && ["space", "changes", "overview"].includes(state.view)) render().catch(() => {});
}

// A rule whose latest runs failed is counted on the Cleanup tab until it runs again.
function failingBadge(failing) {
  if (!failing) return;
  state.failing = failing;
  needs();
  const tab = document.querySelector('nav[aria-label=Main] button[data-view="rules"]');
  let badge = tab.querySelector(".nav-badge");
  if (!failing.length) return badge?.remove();
  if (!badge) tab.append((badge = el("span", "nav-badge")));
  badge.textContent = failing.length;
  badge.title = failing.map((f) => `${f.name}: failed ${counted(f.runs, "run")} in a row`).join("\n");
  badge.setAttribute("aria-label", `${counted(failing.length, "rule")} failing`);
}
// A few words for the card; the full message is in its tooltip and the history.
function shortReason(reason) {
  const r = (reason || "").replace(/^Exit code \d+ · (error: )?/i, "");
  if (/lock/i.test(r)) return "Lock held by another process";
  if (/not installed|not found/i.test(r)) return "Tool not installed";
  if (/timeout|timed out/i.test(r)) return "Timed out";
  return r.length > 48 ? `${r.slice(0, 47)}…` : r || "The last run failed";
}

/* ---------- overview ---------- */
async function overview() {
  const data = await latest("overview", `/api/overview?hours=${state.hours}&mode=${state.mode}`);
  if (!data) return;
  liveStatus(data.summary);
  scanStatus(data.scan);
  const sample = data.summary.current;
  if (sample) {
    const [n, unit] = bytes(sample.free).split(" ");
    $("free").replaceChildren(document.createTextNode(n), el("small", null, unit));
    $("used").textContent = bytes(sample.used);
    $("total").textContent = bytes(sample.total);
  }
  const trend = data.trend;
  // Free space over 24 hours, from the samples: the same figure as the sidebar and the menu bar.
  const day = data.summary.free_day;
  const dd = $("day-delta");
  dd.textContent = day === null || day === undefined ? "—" : bytes(day, true);
  dd.className = day < -(2 ** 20) ? "up" : day > 2 ** 20 ? "down" : "";
  capacity(sample, data.top, data.home, data.hidden);
  ledger(data.hidden);
  homeList(data.home);
  // The server already left out replaced or moved entries with little net change.
  // Five two-line rows keep the row as tall as the six-row cards beside it.
  const changes = data.changes.sources.slice(0, 5);
  const top = Math.max(1, ...changes.map(changeWeight));
  $("change-list").replaceChildren(
    ...(changes.length
      ? changes.map((c) => deltaRow(c, top))
      : [empty(data.changes.baseline ? "No changes over 8 MiB" : "Shown after the first scan")]),
  );
  $("file-list").replaceChildren(
    ...(data.files.length
      ? data.files.slice(0, 6).map((f) => {
          // A clone or a file with other hard links frees less than its size.
          const shared = f.exclusive_bytes !== null && f.exclusive_bytes < 0.99 * f.bytes;
          const sub = whereOf(f.path);
          return withLabel(mini(base(f.path), shared ? `frees ${bytes(f.exclusive_bytes)} · ${sub}` : sub, el("span", "size", bytes(f.bytes)), () => reveal(f.path)), f);
        })
      : [empty("Shown after the first scan")]),
  );
  const end = Math.floor(Date.now() / 1000);
  freeChart($("trend"), trend, data.forecast, { start: end - state.hours * 3600, end });
  if (state.mode === "agents" && data.sessions) {
    // Coding-agent sessions by bytes written in 24 hours, as on the Agent view.
    const list = data.sessions.sessions.filter((s) => s.written).slice(0, 6);
    const most = list[0]?.written || 1;
    $("writers").replaceChildren(
      ...(list.length ? list.map((s) => sessionWriter(s, most)) : [empty(data.sessions.samples ? "No agent wrote in 24 hours" : "Waiting for the next process sample")]),
    );
  } else {
    const key = state.mode === "interval" ? "delta" : "lifetime";
    const writers = data.writers.slice(0, 6);
    const most = writers[0]?.[key] || 1;
    $("writers").replaceChildren(
      ...(writers.length ? writers.map((p) => writerRow(p, p[key], most)) : [empty("Waiting for the next process sample")]),
    );
  }
  weekly(data);
  needs();
  builds().catch(() => {});
}
// The 24-hour change of free space next to Changes in the sidebar, as on the Overview.
function navNet(free) {
  const tag = $("changes-count");
  tag.hidden = free === null || free === undefined || Math.abs(free) < 2 ** 20;
  if (tag.hidden) return;
  tag.textContent = bytesShort(free, true);
  tag.className = `nav-count ${free < 0 ? "up" : "down"}`;
  tag.title = `Free space in 24 hours: ${bytes(free, true)}`;
}
// A process by its app's name: helpers named by bundle id
// (com.apple.Safari.SafeBrowsing.Service) by the app part (Safari).
const APP_NAMES = { "com.google.Chrome": "Google Chrome", "com.microsoft.VSCode": "Visual Studio Code" };
function appName(name) {
  const m = /^(?:com|org|net|io|dev|app|co)\.[\w-]+\.([\w-]+)(\.|$)/i.exec(name || "");
  // A helper (vendor.App.Helper) or an app named in capitals (com.apple.Safari).
  if (!m || (!m[2] && !/^[A-Z]/.test(m[1]))) return name;
  return APP_NAMES[m[0].replace(/\.$/, "")] || m[1];
}
// A process: initial, app name, a thin meter, bytes written; bundle id and PID on hover.
function writerRow(p, value, most) {
  const row = el("div", "writer");
  const name = appName(p.name);
  const av = el("span", "av", (name.match(/[a-z0-9]/i)?.[0] || "?").toUpperCase());
  av.setAttribute("aria-hidden", "true");
  const mid = el("div", "who-col");
  const meter = el("span", "meter");
  const fill = el("b");
  fill.style.width = `${(100 * value) / most}%`;
  meter.append(fill);
  mid.append(el("span", "name", name), meter);
  row.append(av, mid, el("span", "size", bytes(value)));
  row.title = name === p.name ? `${p.name} · PID ${p.pid}` : `${name} · ${p.name} · PID ${p.pid}`;
  return row;
}
/* ---------- agent sessions ---------- */
// A coding-agent session: agent chip, working folder, a meter of bytes written
// in the window (sampled every 5 minutes, a lower bound), the folder's recorded
// growth, writes over the window and whether the agent still runs. A session
// nested in another listed one follows it, indented.
const AGENT_HUES = { claude: "#c77b68", codex: "#5a98cb", cursor: "#3ca694", gemini: "#30a4aa", copilot: "#7491d0", aider: "#60a474", opencode: "#b57baf", goose: "#c87979", amp: "#b98749" };
function agentHue(agent) {
  if (AGENT_HUES[agent]) return AGENT_HUES[agent];
  let h = 0;
  for (const c of agent || "") h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return PALETTE[h % PALETTE.length];
}
function agentChip(s) {
  const av = el("span", "av agent-av", (s.agent_name.match(/[a-z0-9]/i)?.[0] || "?").toUpperCase());
  av.style.setProperty("--hue", agentHue(s.agent));
  av.setAttribute("aria-hidden", "true");
  return av;
}
// The working folder as Diskline records it (cwd_growth.path), else as the process reported it.
function sessPath(s) {
  return s.cwd && s.cwd !== "/" ? s.cwd_growth?.path || s.cwd : null;
}
function sessName(s) {
  const path = sessPath(s);
  return path ? base(path) : s.agent_name;
}
// "Claude Code · since 03:01 · ~/work": several sessions often share a folder.
function sessSub(s) {
  const path = sessPath(s);
  const since = `since ${timeLabel(s.started, Date.now() / 1000 - s.started > 86400)}`;
  return path ? `${s.agent_name} · ${since} · ${whereOf(path)}` : `${s.agent_name} · ${since} · PID ${s.pid}`;
}
function sessTitle(s) {
  const path = sessPath(s);
  return [
    `${s.agent_name} · ${s.program} · PID ${s.pid}`,
    path ? `${disp(path)}${s.cwd_basis === "children" ? " (where its processes work)" : ""}` : "No working folder",
    `Started ${timeLabel(s.started)} · ${s.alive ? "running" : `ended ${ago(s.last_seen)}`} · ${count(s.processes)} ${s.processes === 1 ? "process" : "processes"}`,
    `Written ${bytes(s.written)} in the window, ${bytes(s.written_total)} since it started`,
    `${SURE[s.certainty]} · ${s.basis}`,
  ].join("\n");
}
function sessionWriter(s, most) {
  const row = el("button", "writer");
  row.type = "button";
  const mid = el("div", "who-col");
  const meter = el("span", "meter");
  const fill = el("b");
  fill.style.width = `${(100 * s.written) / most}%`;
  meter.append(fill);
  mid.append(el("span", "name", sessName(s)), meter);
  row.append(agentChip(s), mid, el("span", "size", bytes(s.written)));
  row.title = sessTitle(s);
  row.onclick = () => go("agent");
  return row;
}
function writeBars(s, data) {
  const host = el("span", "sess-bars");
  const top = Math.max(1, ...s.spark);
  s.spark.forEach((v, i) => {
    const bar = el("i", v ? "" : "z");
    bar.style.height = `${v ? 3 + (v / top) * 15 : 2}px`;
    bar.title = `${timeLabel(data.since + i * data.spark_step)} · ${v ? bytes(v) : "nothing sampled"}`;
    host.append(bar);
  });
  host.style.setProperty("--hue", agentHue(s.agent));
  host.setAttribute("role", "img");
  host.setAttribute("aria-label", `Written over the window, peak ${bytes(top)} per ${Math.round(data.spark_step / 60)} min`);
  return host;
}
function growthCell(s) {
  const g = s.cwd_growth;
  const cell = el("span", "sess-growth sure-amount");
  if (!g || g.delta === null || g.delta === undefined) {
    cell.append(el("span", "flat", "—"));
    cell.title = g?.basis || "No working folder";
    return cell;
  }
  const flat = Math.abs(g.delta) < 2 ** 20;
  cell.append(sure(g), el("span", flat ? "flat" : g.delta > 0 ? "up" : "down", flat ? "≈ 0" : bytesShort(g.delta, true)));
  const top = g.top.map((t) => `${disp(t.path)} ${bytes(t.delta, true)}`);
  const lines = [`${disp(g.path)} ${bytes(g.delta, true)} since the session started (${timeLabel(g.since)})`, ...top];
  // Another session works in, inside or around this folder: the change is not this one's alone.
  if (g.shared) {
    cell.classList.add("shared");
    const n = g.shared_with.length;
    lines.push(`Shared with ${n} other session${n === 1 ? "" : "s"} working in or around this folder`);
  }
  cell.title = [...lines, g.basis].join("\n");
  return cell;
}
function sessRow(s, most, data) {
  const path = sessPath(s);
  const row = el("button", `sess${s.depth ? " nested" : ""}${s.alive ? "" : " ended"}`);
  row.type = "button";
  if (s.depth) row.style.setProperty("--depth", Math.min(s.depth, 3));
  const who = el("span", "who-col");
  who.append(el("span", "name", sessName(s)), el("span", "sub", sessSub(s)));
  const meter = el("span", "meter");
  const fill = el("b");
  fill.style.width = `${s.written ? Math.max(1.5, (100 * s.written) / most) : 0}%`;
  fill.style.background = agentHue(s.agent);
  meter.append(fill);
  const dot = el("i", `alive ${s.alive ? "on" : ""}`);
  dot.setAttribute("role", "img");
  dot.setAttribute("aria-label", s.alive ? "Running" : "Ended");
  row.append(agentChip(s), who, meter, el("span", `size${s.written ? "" : " none"}`, s.written ? bytes(s.written) : "—"), growthCell(s), writeBars(s, data), dot);
  row.title = sessTitle(s);
  // A recorded folder opens in Space.
  if (path && s.cwd_growth?.delta !== null && s.cwd_growth?.delta !== undefined) row.onclick = () => reveal(path);
  else row.classList.add("static");
  return row;
}
// Nested sessions right after the listed session they run in.
function sessOrder(list) {
  const kids = new Map();
  for (const s of list) if (s.parent_listed) kids.set(s.parent, [...(kids.get(s.parent) || []), s]);
  const out = [];
  const seen = new Set();
  const visit = (s, depth) => {
    if (seen.has(s.id)) return;
    seen.add(s.id);
    out.push({ ...s, depth });
    for (const k of kids.get(s.id) || []) visit(k, depth + 1);
  };
  for (const s of list) if (!s.parent_listed) visit(s, 0);
  for (const s of list) visit(s, 0); // parents that point at each other
  return out;
}
// What agents wrote against every visible process, one segment per agent.
// The bar compares like with like: the agents' and every process's writes in
// the same samples. The legend counts as the rows do.
function sessShare(data) {
  const host = $("sess-share");
  const all = data.totals.all_written;
  const agents = data.totals.sampled;
  const sampled = data.totals.sampled_by_agent || {};
  const by = Object.entries(data.totals.by_agent || {}).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
  host.hidden = !all || !by.length;
  if (host.hidden) return host.replaceChildren();
  const bar = el("div", "share-bar");
  const legend = el("div", "share-legend");
  legend.title = "Written in the period, as the rows below count it: with what a session had written before Diskline first saw it";
  const names = Object.fromEntries(data.sessions.map((s) => [s.agent, s.agent_name]));
  for (const [agent, v] of by) {
    const part = sampled[agent] || 0;
    if (part > 0) {
      const seg = el("i");
      seg.style.width = `${(100 * part) / all}%`;
      seg.style.background = agentHue(agent);
      seg.title = `${names[agent] || agent} · ${bytes(part)} in these samples`;
      bar.append(seg);
    }
    const item = el("span", "who");
    const sw = el("i", "sw");
    sw.style.background = agentHue(agent);
    item.append(sw, el("span", null, names[agent] || agent), el("b", null, bytes(v)));
    legend.append(item);
  }
  const n = data.samples;
  const since = timeLabel(data.sampled_since, Date.now() / 1000 - data.sampled_since > 86400);
  const coverage = `in ${n} sample${n === 1 ? "" : "s"} since ${since}`;
  bar.title = `Other processes · ${bytes(Math.max(0, all - agents))} ${coverage}`;
  bar.setAttribute("role", "img");
  bar.setAttribute("aria-label", `Agents wrote ${bytes(agents)} of ${bytes(all)} ${coverage}`);
  const pct = el("span", "share-pct");
  pct.append(document.createTextNode(`${Math.round((100 * agents) / all)}%`), el("small", null, `of writes ${coverage}`));
  pct.title = `Agents wrote ${bytes(agents)} of the ${bytes(all)} your processes wrote ${coverage}`;
  host.replaceChildren(pct, bar, legend);
  return host;
}
async function agentSessions() {
  const data = await latest("sessions", `/api/sessions?window=${state.sessWindow}`);
  if (!data) return;
  const ended = data.totals.sessions - data.totals.alive;
  $("sess-count").textContent = data.totals.sessions ? `${data.totals.alive} running${ended ? ` · ${ended} ended` : ""}` : "";
  $("sess-count").title = data.names;
  sessShare(data);
  const list = sessOrder(data.sessions);
  const most = Math.max(1, ...list.map((s) => s.written));
  $("sess-head").hidden = !list.length;
  $("sess-head").title = data.basis;
  $("sessions").replaceChildren(
    ...(list.length ? list.map((s) => sessRow(s, most, data)) : [empty(data.samples ? "No coding agent seen in this period" : "Waiting for the next process sample")]),
  );
}
// Largest step of a change, for diverging bars: moves and replacements by what moved.
function changeWeight(x) {
  return Math.max(Math.abs(x.delta), x.moved_bytes || 0);
}
function diverge(x, top) {
  const neutral = x.change && Math.abs(x.delta) < NET_SHOWN;
  const bar = el("span", "diverge"),
    fill = el("i", `${neutral ? "moved" : x.delta > 0 ? "grow" : "shrink"} ${x.synthetic ? "unseen" : ""}`);
  const width = (50 * (neutral ? changeWeight(x) : Math.abs(x.delta))) / top;
  fill.style.width = `${Math.max(width, 0.8)}%`;
  if (neutral) fill.style.left = `${50 - width / 2}%`;
  bar.append(fill);
  return bar;
}
// What kind of change, as a short tag after the name.
function kindTag(x) {
  if (x.kind === "gone") return el("span", "tag", "Deleted");
  if (x.new) return el("span", "tag", "New");
  if (x.change === "moved") return el("span", "tag", "Moved");
  if (x.change === "churn") return el("span", "tag", "Replaced");
  return null;
}
function amountText(x) {
  const neutral = x.change && Math.abs(x.delta) < NET_SHOWN;
  const flat = Math.abs(x.delta) < 2 ** 20;
  if (neutral) return el("span", "flat", x.change === "moved" ? "Moved" : "Replaced");
  return el("span", flat ? "flat" : x.delta > 0 ? "up" : "down", flat ? "≈ 0" : bytes(x.delta, true));
}
// An Overview change: name and tag, where (with its label), a diverging bar, certainty and amount.
function deltaRow(c, top) {
  const row = el("button", "drow");
  row.type = "button";
  const title = el("span", "title");
  title.append(el("span", "name", changeName(c)));
  const tag = kindTag(c);
  if (tag) title.append(tag);
  const right = el("span", "sure-amount amount");
  right.append(sure(c), amountText(c));
  row.append(title, diverge(c, top), right, el("span", "sub", changeSub(c)));
  withLabel(row, c);
  row.title = `${c.synthetic ? changeName(c) : disp(c.path || c.parent || "")}${c.basis ? `\n${SURE[c.certainty]} · ${c.basis}` : ""}`;
  row.onclick = () => openChange(c);
  return row;
}
function mini(title, sub, right, onclick, tag = "button") {
  const row = el(tag, "mini");
  if (tag === "button") row.type = "button";
  row.append(el("span", "name", title), right, el("span", "sub", sub));
  row.title = sub ? `${sub}/${title}` : title;
  if (onclick) row.onclick = onclick;
  return row;
}
// Folded entries still grew or shrank by their net change; show it when it matters.
const NET_SHOWN = 8 * 2 ** 20;
function changeChip(c) {
  if (c.change && Math.abs(c.delta) < NET_SHOWN) return el("span", "chip flat", c.change === "moved" ? "Moved" : "Replaced");
  return chip(c.delta, c.new, c.kind);
}
// A churn entry stands for a folder's items matching a pattern, e.g. archive-v0/*.
// Synthetic rows (growth no scanned folder explains, other volumes) have no path.
const SYNTHETIC_SUB = { unseen: "Snapshots, unreadable folders, open files…", volumes: "Swap, sleep image, system, your volumes" };
// Space no scanned folder explains is "Not in any folder", grown or freed.
const NOT_IN_FOLDER = "Not in any folder";
function changeName(c) {
  if (c.synthetic) return c.kind === "unseen" ? NOT_IN_FOLDER : c.name;
  return c.change === "churn" ? `${base(c.parent)}/${c.pattern}` : base(c.path);
}
function changeDir(c) {
  return dirOf(c.change === "churn" ? c.parent : c.path);
}
function changeSub(c) {
  if (!c.synthetic) return c.change === "churn" ? disp(changeDir(c)) : whereOf(c.path);
  // The volume compared with du (no Size recorded at one end): clones land here too.
  if (c.kind === "unseen" && c.scanned_basis === "bytes" && state.platform !== "linux") return "Snapshots, unreadable folders, clones…";
  return SYNTHETIC_SUB[c.kind] || "";
}
function openChange(c) {
  if (c.synthetic) {
    state.ledgerOpen = true;
    if (state.view === "overview") ledger(state.hidden);
    else go("overview");
  } else if (c.change === "churn") go("space", c.parent);
  else if (c.kind === "gone") go("space", dirOf(c.path));
  else reveal(c.path);
}
function capacity(sample, top, home, hidden) {
  const bar = $("capbar"),
    legend = $("legend");
  if (!sample) return;
  const parts = [];
  if (top) {
    // Attributed sizes add up to the space in use, as the hidden-space residual assumes.
    const rootBytes = sized(top.node);
    for (const child of top.children) {
      if (home && holdsHome(child, home.node.path)) {
        parts.push({ label: "Home", bytes: sized(home.node), path: home.node.path });
        const rest = sized(child) - sized(home.node);
        if (rest > 0) parts.push({ label: base(child.path), bytes: rest, path: child.path });
      } else if (child.kind === "d" || child.kind === "f") parts.push({ label: child.path, bytes: sized(child), path: child.path });
    }
    parts.sort((a, b) => b.bytes - a.bytes);
    const shown = parts.splice(0, 6);
    const rest = parts.reduce((a, p) => a + p.bytes, 0) + Math.max(0, rootBytes - top.children.reduce((a, c) => a + sized(c), 0));
    if (rest > 0) shown.push({ label: "Other", bytes: rest, path: "/" });
    shown.forEach((p, i) => (p.color = PALETTE[i % PALETTE.length]));
    const unseen = Math.max(0, sample.used - rootBytes);
    shown.push({ label: NOT_IN_FOLDER, bytes: unseen, cls: "hatch", action: toggleLedger });
    parts.length = 0;
    parts.push(...shown);
  } else {
    parts.push({ label: "Used", bytes: sample.used, color: PALETTE[0] });
  }
  // Other volumes of the APFS container share its free space with Data.
  const others = hidden?.container?.others;
  if (others > 0) parts.push({ label: "Other volumes", bytes: others, cls: "hatch vols", action: toggleLedger });
  parts.push({ label: "Free", bytes: sample.free, color: "var(--free)", cls: "free" });
  // ext4 and similar keep blocks for root: neither used nor free.
  const reserved = sample.total - sample.used - sample.free;
  if (state.platform === "linux" && reserved > 0) parts.push({ label: "Reserved for root", bytes: reserved, color: "var(--line2)" });
  const total = parts.reduce((a, p) => a + p.bytes, 0) || 1;
  bar.replaceChildren(
    ...parts.map((p) => {
      const seg = el("i", p.cls);
      seg.style.flex = `${p.bytes / total} 0 0`;
      if (p.color) seg.style.background = p.color;
      seg.title = `${p.label} · ${bytes(p.bytes)}`;
      if (p.path) seg.onclick = () => go("space", p.path);
      else if (p.action) seg.onclick = p.action;
      return seg;
    }),
  );
  bar.setAttribute("aria-label", parts.map((p) => `${p.label} ${bytes(p.bytes)}`).join(", "));
  legend.replaceChildren(
    ...parts.map((p) => {
      const item = el(p.path || p.action ? "button" : "span");
      if (p.path || p.action) {
        item.type = "button";
        item.onclick = p.action || (() => go("space", p.path));
        if (p.action === toggleLedger) {
          item.setAttribute("aria-controls", "ledger");
          item.setAttribute("aria-expanded", String(state.ledgerOpen));
        }
      }
      const sw = el("i", `sw ${p.cls || ""}`);
      if (p.color) sw.style.background = p.color;
      item.append(sw, el("span", null, p.label), el("b", null, bytes(p.bytes)));
      return item;
    }),
    el("span", "legend-total", bytes(sample.total)),
  );
}
/* ---------- hidden space ---------- */
function toggleLedger() {
  state.ledgerOpen = !state.ledgerOpen;
  for (const b of $("legend").querySelectorAll("[aria-controls=ledger]")) b.setAttribute("aria-expanded", String(state.ledgerOpen));
  ledger(state.hidden);
}
function ledgerRow(title, size, sub, action, part) {
  const right = el("span", "sure-amount");
  right.append(sure(part), el("span", `size ${size === null || size === undefined ? "unknown" : ""}`, size === null || size === undefined ? "Size unknown" : bytes(size)));
  const row = mini(title, sub, right, action, action ? "button" : "div");
  row.title = part?.basis ? `${sub}\n${SURE[part.certainty]} · ${part.basis}` : sub;
  return row;
}
function ledgerGroup(title, total, hint, rows) {
  const group = el("div", "ledger-group");
  const head = el("div", "ledger-head");
  head.append(el("span", "kicker", total === null || total === undefined ? title : `${title} · ${bytes(total)}`), el("span", "hint", hint));
  group.append(head, ...rows);
  return group;
}
function ledger(hidden) {
  const host = $("ledger");
  state.hidden = hidden;
  host.hidden = !hidden || !state.ledgerOpen;
  if (host.hidden) return;
  const rows = [];
  for (const p of hidden.parts) {
    if (p.key === "unreadable") {
      const names = p.examples.slice(0, 3).map((e) => e.label || base(e.path));
      const linux = state.platform === "linux";
      const access = linux ? "" : ` · Full Disk Access ${p.fda || "unknown"}`;
      const sub = `${counted(p.count, "folder")}${access}${names.length ? ` · ${names.join(", ")}` : ""}`;
      const row = ledgerRow(p.label, p.bytes, sub, p.fda === "on" || linux ? null : fdaDialog, p);
      row.title = `${p.note}\n${SURE[p.certainty] || ""} · ${p.basis || ""}`;
      rows.push(row);
    } else if (p.key === "protected") {
      if (!p.count) continue;
      rows.push(ledgerRow(p.label, p.bytes, p.folders.map((f) => f.label).join(", "), () => go("space", "/"), p));
    } else if (p.key === "mounts") {
      if (!p.count) continue;
      const row = ledgerRow(p.label, p.bytes, `${p.mounts.map((m) => m.point).join(", ")} · ${p.note}`, null, p);
      row.title = `${SURE[p.certainty] || ""} · ${p.basis || ""}`;
      rows.push(row);
    } else if (p.key === "snapshots") {
      const newest = p.snapshots[0];
      const sub = p.count === null ? "Could not list snapshots" : !p.count ? "None on this Mac" : `${counted(p.count, "snapshot")}${newest?.date ? ` · newest ${timeLabel(newest.date)}` : ""} · ${p.note}`;
      rows.push(ledgerRow(p.label, p.count === 0 ? 0 : p.bytes, sub, null, p));
    } else if (p.key === "open_deleted") {
      if (p.count === 0) continue;
      const top = p.files.slice(0, 2).map((f) => `${f.process} · ${base(f.path)}`);
      rows.push(ledgerRow(p.label, p.bytes, top.length ? top.join(", ") : p.note, null, p));
    } else if (p.key === "unexplained") {
      const row = ledgerRow(p.label, p.bytes, p.note, null, p);
      row.classList.add("rest");
      rows.push(row);
    }
  }
  const purge = hidden.purgeable;
  if (purge && purge.bytes !== null && purge.bytes !== undefined) {
    const row = ledgerRow("Purgeable", purge.bytes, "macOS frees it on demand · overlaps the rows above", null, purge);
    row.title = `${purge.note}\n${SURE[purge.certainty] || ""} · ${purge.basis || ""}`;
    rows.push(row);
  }
  const basis = hidden.scanned_basis === "bytes" ? "du until the next full scan" : "each block once";
  const groups = [ledgerGroup(NOT_IN_FOLDER, hidden.residual, `${volumeLabel()} used minus scanned folders (${basis}) · measured ${ago(hidden.updated)}`, rows)];
  const box = hidden.container;
  if (box) {
    const vols = box.volumes
      .filter((v) => !v.data && v.used > 0)
      .map((v) => {
        const sub = [v.label, v.purpose, v.mount, v.swap ? `swap ${bytes(v.swap.used)} of ${bytes(v.swap.total)}` : null].filter(Boolean).join(" · ");
        return ledgerRow(v.name, v.used, sub || "Your own volume", null, v);
      });
    groups.push(ledgerGroup("Other volumes", box.others, "Share free space with Data · not scanned", vols));
  }
  const legend = sureLegend();
  legend.classList.add("wide");
  host.replaceChildren(...groups, legend);
}
function homeList(home) {
  const host = $("home-list");
  if (home) paletteFolders(home);
  if (!home) return host.replaceChildren(empty("Shown after the first scan"));
  // Six rows, as the 24h and Top writers cards beside it.
  const kids = home.children.filter((k) => sized(k) > 0).slice(0, 6);
  const top = sized(kids[0]) || 1;
  host.replaceChildren(
    ...kids.map((k) => {
      const row = el("button", "bar-row");
      row.type = "button";
      const fill = el("i", "fill");
      fill.style.width = `${(100 * sized(k)) / top}%`;
      const track = el("span", "track");
      track.append(fill);
      row.append(el("span", "name", base(k.path)), el("span", "size", bytes(sized(k))), track);
      row.title = sizeLine(k);
      row.onclick = () => go("space", k.kind === "d" ? k.path : home.node.path);
      return row;
    }),
  );
}

/* ---------- needs you ---------- */
// What wants the owner: failing cleanup rules, space no scanned folder explains,
// and folders the scanner may not read.
function needRow(kind, title, sub, when, onclick) {
  const row = el("button", "need");
  row.type = "button";
  const mark = el("span", `need-mark ${kind}`, kind === "bad" ? "!" : kind === "unknown" ? "?" : "");
  mark.setAttribute("aria-hidden", "true");
  row.append(mark, el("span", "name", title), el("span", "when", when), el("span", "sub", sub));
  row.onclick = onclick;
  return row;
}
function needs() {
  const host = $("needs");
  const rows = [];
  for (const f of state.failing || []) {
    const row = needRow("bad", `${f.name} failed ${f.runs}×`, shortReason(f.reason), f.since ? ago(f.since) : "", () => (location.hash = `#rules=${encodeURIComponent(f.scope)}`));
    row.title = f.reason || "";
    rows.push(row);
  }
  const hidden = state.hidden;
  const rest = hidden?.parts?.find((p) => p.key === "unexplained");
  if (rest && rest.bytes >= GiB)
    rows.push(
      needRow("unknown", `${bytes(rest.bytes)} not in any folder`, "Cause unknown", ago(hidden.updated), () => {
        if (!state.ledgerOpen) toggleLedger();
        $("ledger").scrollIntoView({ block: "nearest", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
      }),
    );
  const unread = hidden?.parts?.find((p) => p.key === "unreadable");
  if (unread && unread.fda === "off" && state.platform !== "linux")
    rows.push(needRow("warn", "Full Disk Access is off", `${counted(unread.count, "folder")} can't be read`, "", () => fdaDialog().catch((e) => notice(e.message))));
  host.replaceChildren(...(rows.length ? rows : [empty("Nothing needs you")]));
}

/* ---------- builds ---------- */
// Commands run with `diskline run`: free space during each run with its
// low-water mark, and the headroom check for one label: free space now
// against the predicted need (peak × 1.15) and the alert reserve.
const VERDICT = { go: "Go", tight: "Tight", unknown: "No runs yet" };
async function builds() {
  const query = state.buildLabel ? `?label=${encodeURIComponent(state.buildLabel)}` : "";
  const data = await latest("runs", `/api/runs${query}`);
  if (!data) return;
  const row = $("builds");
  row.hidden = !data.labels.length;
  if (row.hidden) return;
  $("builds-note").textContent = `free space every ${data.interval} s`;
  const runs = data.runs.slice(0, 5);
  // One depth scale for every curve, so a small dip looks small.
  const depth = Math.max(64 * 2 ** 20, ...runs.map((r) => r.peak_need || 0));
  $("run-list").replaceChildren(...runs.map((r) => runRow(r, depth)));
  labelPicker(data.labels, data.check?.label);
  headroomGauge(data.check);
}
function chooseBuild(label) {
  state.buildLabel = label;
  builds().catch((e) => notice(e.message));
}
function labelPicker(labels, chosen) {
  const pick = $("headroom-label");
  pick.replaceChildren(
    ...labels.map((l) => {
      const option = el("option", null, l.label);
      option.value = l.label;
      option.selected = l.label === chosen;
      return option;
    }),
  );
  pick.onchange = () => chooseBuild(pick.value);
}
function duration(seconds) {
  if (seconds === null || seconds === undefined) return "";
  const s = Math.round(seconds);
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
  return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
}
function runMark(r) {
  const kind = r.state === "running" ? "live" : r.state === "lost" ? "unknown" : r.exit_code === 0 ? "ok" : "bad";
  const mark = el("span", `run-mark ${kind}`, { ok: "✓", bad: "!", unknown: "?", live: "" }[kind]);
  mark.setAttribute("aria-hidden", "true");
  return mark;
}
function runSub(r) {
  const parts = [ago(r.started)];
  if (r.state === "running") parts.push("running");
  else if (r.state === "lost") parts.push("not recorded");
  else parts.push(duration(r.seconds), r.signal ? `signal ${r.signal}` : `exit ${r.exit_code}`);
  return parts.join(" · ");
}
// Free space below the run's start, on the shared depth scale: the line is
// the series, the dot and dashed line its lowest point.
function runCurve(r, depth) {
  const W = 200,
    H = 34,
    top = 4,
    h = H - top - 4;
  // Stretched to its column; strokes keep their width and the dot (a
  // zero-length line with round caps) stays round.
  const s = svg("svg", { class: "run-curve", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true" });
  const pts = r.series || [];
  if (pts.length < 2 || r.free_start === null) return s;
  const end = Math.max(pts.at(-1)[0], 0.001);
  const x = (t) => 1 + ((W - 2) * t) / end;
  const y = (free) => top + (h * Math.min(1, Math.max(-0.1, (r.free_start - free) / depth)));
  const line = pts.map(([t, f], i) => `${i ? "L" : "M"}${x(t).toFixed(1)},${y(f).toFixed(1)}`).join("");
  s.append(svg("path", { class: "base", d: `M0,${top}H${W}` }));
  s.append(svg("path", { class: "fill", d: `${line}L${x(end).toFixed(1)},${top}L${x(0).toFixed(1)},${top}Z` }));
  s.append(svg("path", { class: "line", d: line }));
  if (r.peak_need > 0) {
    const ly = y(r.free_low);
    s.append(svg("path", { class: "low", d: `M0,${ly.toFixed(1)}H${W}` }));
    s.append(svg("path", { class: "dot", d: `M${x(r.low_at).toFixed(1)},${ly.toFixed(1)}h0` }));
  }
  return s;
}
function runRow(r, depth) {
  const row = el("button", "run");
  row.type = "button";
  const who = el("span", "run-who");
  const sub = el("span", "sub", runSub(r));
  if (r.overlaps?.length) {
    const tag = el("span", "run-tag", "overlap");
    tag.title = "Another recorded run ran at the same time: an upper bound";
    sub.append(" ", tag);
  }
  who.append(el("span", "name", r.label), sub);
  const amount = el("span", "run-amt");
  amount.append(el("b", null, r.peak_need === null ? "—" : bytes(r.peak_need)), el("span", null, "peak"));
  row.append(runMark(r), who, runCurve(r, depth), amount);
  row.title = [r.command, r.cwd, r.free_low !== null ? `Lowest ${bytes(r.free_low)} free after ${duration(r.low_at)} · net ${bytes(r.net, true)}` : "", r.basis]
    .filter(Boolean)
    .join("\n");
  row.onclick = () => chooseBuild(r.label);
  return row;
}
// Free space now as a bar: the reserve hatched at its start, the predicted
// need taken from its end, and what would be missing past it.
function headroomGauge(c) {
  const host = $("headroom");
  if (!c) {
    host.replaceChildren(empty("No runs yet"));
    return;
  }
  const head = el("div", "hr-head");
  const title = c.verdict === "free_first" ? `Free ${bytes(c.to_free)} first` : VERDICT[c.verdict];
  head.append(el("span", `hr-verdict ${c.verdict}`, title));
  // ≥ when a run nearly filled the disk: it may have needed more than it got.
  if (c.need_bytes !== null) head.append(el("span", "hr-need", `needs ${c.lower_bound ? "≥" : "≈"} ${bytes(c.need_bytes)}`));
  // What its peak would leave: the number the verdict rests on.
  const left =
    c.free_after === null
      ? `${bytes(c.free)} free now`
      : c.free_after < 0
        ? `${bytes(c.short_by)} short at its peak`
        : `${bytes(c.free_after)} left at its peak${c.verdict === "tight" ? `, under the ${bytes(c.reserve)} reserve` : ""}`;
  // The working folder's volume is the tighter one: say which (text node, not markup).
  const where = c.on_working_volume ? ` on ${c.volume}` : "";
  const free = Math.max(0, c.free),
    need = c.need_bytes || 0;
  const scale = Math.max(free, need, 1);
  const pct = (v) => `${(100 * Math.max(0, v)) / scale}%`;
  const bar = el("div", "hr-bar");
  bar.setAttribute("role", "img");
  bar.setAttribute("aria-label", `${bytes(free)} free, needs ${bytes(need)}, reserve ${bytes(c.reserve)}`);
  const part = (cls, left, width) => {
    const p = el("i", cls);
    p.style.left = pct(left);
    p.style.width = pct(width);
    return p;
  };
  bar.append(part("hr-free", 0, free), part("hr-res", 0, Math.min(c.reserve, scale)));
  if (need) {
    // Anchored at the end of free space, so a small need still shows there.
    const take = part(`hr-take ${c.verdict}`, 0, Math.min(need, free));
    take.style.left = "auto";
    take.style.right = `${100 - (100 * free) / scale}%`;
    bar.append(take);
  }
  if (need > free) bar.append(part("hr-short", free, need - free));
  const keys = el("div", "hr-keys");
  for (const [cls, text, value] of [
    ["hr-free", "Free", free],
    [`hr-take ${c.verdict}`, "Need", c.need_bytes],
    ["hr-res", "Reserve", c.reserve],
  ]) {
    const key = el("span", "hr-key");
    key.append(el("i", cls), document.createTextNode(text), el("b", null, bytes(value)));
    keys.append(key);
  }
  const parts = [head, el("div", "hr-left", left + where), bar, keys];
  if (c.peaks.length) parts.push(peakBars(c));
  if (c.targets?.length) parts.push(el("div", "hr-caption", "Largest cleanup targets"));
  for (const t of c.targets || []) {
    const row = mini(t.name, t.path || "", el("span", "size", bytes(t.recorded_bytes)), () => (location.hash = "#rules"));
    row.classList.add("hr-target");
    parts.push(row);
  }
  host.replaceChildren(...parts);
}
// The last runs' peaks, oldest first, against the predicted need (dashed).
function peakBars(c) {
  const wrap = el("div", "hr-peaks");
  const peaks = [...c.peaks].reverse();
  const top = Math.max(c.need_bytes || 0, ...peaks, 1);
  const s = svg("svg", { viewBox: "0 0 100 30", preserveAspectRatio: "none", "aria-hidden": "true" });
  const slots = Math.max(peaks.length, 10),
    w = 100 / slots;
  peaks.forEach((p, i) => {
    const h = Math.max(1, (28 * p) / top);
    const at = slots - peaks.length + i;
    s.append(svg("rect", { x: (at * w + w * 0.18).toFixed(2), y: (30 - h).toFixed(2), width: (w * 0.64).toFixed(2), height: h.toFixed(2) }));
  });
  if (c.need_bytes) {
    const ny = (30 - (28 * c.need_bytes) / top).toFixed(2);
    s.append(svg("path", { class: "need-line", d: `M0,${ny}H100` }));
  }
  const dots = { none: 0, low: 1, medium: 2, high: 3 }[c.confidence] ?? 0;
  const caption = el("div", "hr-caption");
  const sure = el("span", "hr-dots");
  sure.title = `Confidence: ${c.confidence}`;
  for (let i = 0; i < 3; i++) sure.append(el("i", i < dots ? "on" : ""));
  caption.append(sure, el("span", null, c.basis));
  wrap.append(s, caption);
  return wrap;
}

/* ---------- space ---------- */
// The Space view: a zoomable icicle (Kruskal & Landwehr's icicle plot, after
// Bostock's "Zoomable Icicle") or a squarified treemap of the folder, the
// children below, and the folder panel on the right.
const ICE_ROWS = [34, 72, 60, 52];
const ICE_GAP = 3;
const ICE_MS = 450;
// A muted hue for each PALETTE color, in the same order. Lime only ever
// means free space, so the yellow-green ones turn green.
const ICE_HUES = [152, 188, 72, 38, 290, 250, 340, 168, 95, 215];
const SPACE_ICONS = {
  up: ["M10 15V5", "M5 10l5-5 5 5"],
  copy: ["M7.5 7.5h8v9h-8z", "M4.5 12.5v-9h8"],
  check: ["M4.5 10.5l3.5 3.5 7.5-8"],
  refresh: ["M16 10a6 6 0 1 1-2-4.5", "M16 3v4h-4"],
  open: ICONS.folder,
};
const ice = { els: new Map(), layout: null, root: null, width: 0, drawn: null };
let spaceData = null;
function spaceMode() {
  if (!state.spaceMode) {
    let saved = null;
    try {
      saved = localStorage.getItem("diskline.spaceMode");
    } catch {}
    state.spaceMode = saved === "map" ? "map" : "ice";
  }
  return state.spaceMode;
}
function docked() {
  return matchMedia("(min-width: 1240px)").matches;
}
// Names as Space shows them: the volume by its name, the home folder as Home.
let spaceVolume = null;
function spName(path) {
  if (path === "/") return spaceVolume || "Disk";
  if (state.home && path === state.home) return "Home";
  return base(path);
}
// "Home / Library" above the name: where the item is.
function trail(path) {
  if (path === "/") return "";
  const parts = [];
  for (let p = dirOf(path); ; p = dirOf(p)) {
    parts.unshift(spName(p));
    if (p === "/" || p === state.home) break;
  }
  return parts.join(" / ");
}
async function knowVolume() {
  if (spaceVolume) return;
  try {
    spaceVolume = (await api("/api/status")).summary?.volume_name || "Disk";
  } catch {}
}
function depthOf(path) {
  return path === "/" ? 0 : path.split("/").length - 1;
}
function isUnder(path, root) {
  return path !== root && path.startsWith(root === "/" ? "/" : root + "/");
}
async function space() {
  let data;
  const before = spaceData?.node.path ?? null;
  try {
    const filter = state.spaceFilter ? `&category=${state.spaceFilter}` : "";
    data = await latest("space", `/api/space?path=${encodeURIComponent(state.path)}&window=${state.spaceWindow}${filter}`);
  } catch (error) {
    $("crumbs").replaceChildren(el("button", null, spName(state.path)));
    $("ice").replaceChildren(empty(state.scanning ? "Scanning, shown when done" : error.message));
    Object.assign(ice, { layout: null, root: null, drawn: null });
    ice.els.clear();
    $("kids").replaceChildren();
    $("locks").hidden = true;
    return;
  }
  if (!data) return;
  await knowVolume();
  scanStatus(data.scan);
  state.path = data.node.path;
  spaceData = data;
  // Colors follow the unfiltered order (the first ring), so filtering keeps them.
  const order = [...new Set([...(data.rings[0] || []).map((r) => r.path), ...data.children.map((k) => k.path)])];
  state.colors = new Map(order.map((p, i) => [p, PALETTE[i % PALETTE.length]]));
  filterChips(
    $("space-filters"),
    data.label_counts,
    data.filter,
    (key) =>
      work(null, async () => {
        state.spaceFilter = key;
        await space();
      }),
    data.label_total,
  );
  crumbs(data.crumbs);
  locks(data.protected, data.scan);
  chart(data, before);
  kids(data);
  pressed("space-window", "window", data.window);
  peekAfter(before, data);
}
// Which item the panel shows after the folder changes: a pending one, the
// folder just left when going up, else the folder itself. It stays closed
// until a tile or row is picked; going into a folder by its tile or row
// picks that folder (docked panel only).
function peekAfter(before, data) {
  const picked = state.spacePicked;
  state.spacePicked = false;
  const drawer = $("drawer");
  const here = data.node.path;
  const open = drawer.hidden ? null : drawer.dataset.path;
  let target = here;
  if (state.pendingDetail) {
    target = state.pendingDetail;
    state.pendingDetail = null;
    return detail(target).catch((e) => notice(e.message));
  }
  const moved = before !== here;
  if (!moved && open && (open === here || isUnder(open, here))) target = open;
  else if (before && isUnder(before, here)) target = before;
  // As a drawer it covers the chart: going to another folder closes it.
  if (!docked()) {
    if (open && moved) drawer.hidden = true;
    else if (open) detail(target, true).catch(() => {});
    return;
  }
  if (open) detail(target, true).catch(() => {});
  else if (picked) detail(here).catch(() => {});
}
// Going into a folder from its tile or row: the docked panel shows it.
function enter(path) {
  if (path === state.path) return detail(path).catch((e) => notice(e.message));
  state.spacePicked = true;
  go("space", path);
}
function crumbs(paths) {
  const host = $("crumbs");
  host.replaceChildren();
  paths.forEach((p, i) => {
    if (i) host.append(el("span", "sep", "/"));
    const b = el("button", null, spName(p));
    b.type = "button";
    b.onclick = () => go("space", p);
    if (i === paths.length - 1) b.setAttribute("aria-current", "page");
    host.append(b);
  });
  host.scrollLeft = host.scrollWidth;
}
function locks(items, scan) {
  const host = $("locks");
  const relevant = items.filter(
    (p) => !["readable", "absent"].includes(p.state) && (state.path === "/" || p.path.startsWith(state.path + "/")),
  );
  const top = state.path === "/" || (state.home && (state.home === state.path || state.home.startsWith(state.path + "/")));
  const fdaOff = scan && scan.platform !== "linux" && scan.fda !== "on" && top;
  host.hidden = !relevant.length && !fdaOff;
  if (host.hidden) return;
  host.replaceChildren(
    ...relevant.map((p) => {
      const chipEl = el("span", `lock ${p.state === "denied" ? "denied" : ""}`);
      chipEl.append(icon(ICONS.lock), el("span", null, p.state === "denied" ? `${p.label} · denied` : p.state === "pending" ? `${p.label} · reading` : p.label));
      chipEl.title = disp(p.path);
      return chipEl;
    }),
  );
  if (fdaOff) {
    const b = el("button", "lock fda", `Full Disk Access · ${scan.fda_regrant ? "grant again" : "off"}`);
    b.type = "button";
    b.prepend(icon(ICONS.lock));
    b.onclick = fdaDialog;
    host.prepend(b);
  }
  const locked = relevant.filter((p) => p.state === "locked");
  if (locked.length) {
    const b = el("button", "ghost pill allow", "Allow access");
    b.type = "button";
    b.title = "macOS asks once for each kind of folder";
    b.onclick = () =>
      work(b, async () => {
        await api("/api/protected", { keys: locked.map((p) => p.key), allow: true });
        notice("Reading started. Choose Allow in the macOS prompts.");
        await space();
      });
    host.append(b);
  }
}
function measureOf(data) {
  return data.rings_by === "bytes" ? (x) => x.bytes || 0 : (x) => sized(x) || 0;
}
// With a label filter, items outside it stay in place but fade, each by its
// own label: a labelled folder inside an unlabelled one stays bright.
function fadesOut(data, item) {
  return !!data.filter && !!item && (item.category || "unlabeled") !== data.filter;
}
function hueFor(path) {
  const i = PALETTE.indexOf(state.colors.get(path));
  return i < 0 ? null : ICE_HUES[i];
}
function chart(data, before, still = false) {
  const mode = spaceMode();
  $("ice").dataset.mode = mode;
  $("burst-tip").hidden = true;
  $("ice").classList.remove("hovering");
  pressed("space-mode", "mode", mode);
  if (mode === "map") treemap(data);
  else icicle(data, before, still);
  const open = $("drawer").hidden ? null : $("drawer").dataset.path;
  selectTiles(open);
}
// One partition of the folder three levels down: x and w are fractions of
// the width, d the row (0 is the folder). Each parent's part not reached by
// listed children is one hatched "Smaller items" tile.
function iceLayout(data) {
  const measure = measureOf(data);
  const under = new Map();
  for (const ring of data.rings)
    for (const item of ring) {
      if (!under.has(item.parent)) under.set(item.parent, []);
      under.get(item.parent).push(item);
    }
  const out = new Map([[data.node.path, { x: 0, w: 1, d: 0, item: data.node, root: true }]]);
  const place = (item, x, w, d, branch) => {
    const kids = d < 3 ? under.get(item.path) || [] : [];
    if (!kids.length) return;
    const listed = kids.reduce((a, k) => a + measure(k), 0);
    const own = Math.max(measure(item), listed) || 1;
    let at = x;
    for (const k of kids) {
      const kw = (w * measure(k)) / own;
      const b = d === 0 ? k.path : branch;
      out.set(k.path, { x: at, w: kw, d: d + 1, item: k, branch: b, kids: under.has(k.path) });
      place(k, at, kw, d + 1, b);
      at += kw;
    }
    if (x + w - at > 0.0025) out.set(`${item.path}\u0000rest`, { x: at, w: x + w - at, d: d + 1, rest: true, size: own - listed, branch: d === 0 ? null : branch });
  };
  place(data.node, 0, 1, 0, null);
  // A folder whose one child holds all of it (Users → Home) is one tile over
  // both rows, labelled once; the child's own tile stays, unseen, for the zoom.
  const rows = [...out.values()].filter((b) => !b.root && !b.rest).sort((p, q) => p.d - q.d);
  for (const b of rows) {
    const only = under.get(b.item.path);
    if (b.d >= 3 || !only || only.length !== 1 || out.has(`${b.item.path}\u0000rest`)) continue;
    const c = out.get(only[0].path);
    if (!c || measure(c.item) < 0.99 * measure(b.item)) continue;
    const head = b.head || b;
    head.span = (head.span || 1) + 1;
    (head.chain ||= [head.item]).push(c.item);
    Object.assign(c, { merged: true, head });
  }
  return out;
}
function iceHeight() {
  return ICE_ROWS.reduce((a, b) => a + b, 0) + 3 * ICE_GAP;
}
function iceTop(d) {
  if (d < 0) return -ICE_ROWS[1] - ICE_GAP;
  if (d > 3) return iceHeight() + ICE_GAP;
  let top = 0;
  for (let i = 0; i < d; i++) top += ICE_ROWS[i] + ICE_GAP;
  return top;
}
function icePlace(t, b, width, shown) {
  const d = Math.round(b.d);
  const row = (i) => ICE_ROWS[Math.max(0, Math.min(3, i))];
  let height = row(d);
  for (let i = 1; i < (b.span || 1); i++) height += ICE_GAP + row(d + i);
  t.style.left = `${b.x * width + 1}px`;
  t.style.width = `${Math.max(1, b.w * width - 2)}px`;
  t.style.top = `${iceTop(d)}px`;
  t.style.height = `${height}px`;
  t.style.opacity = shown && !b.merged ? "1" : "0";
}
// A tile shows its name whole, or cut with at least six letters left, and
// its size when that fits; otherwise only the tooltip and the list name it.
const TILE_MIN = 64;
let textRuler = null;
function textWidth(text, font) {
  textRuler ||= document.createElement("canvas").getContext("2d");
  textRuler.font = `${font} ${getComputedStyle(document.body).fontFamily}`;
  return textRuler.measureText(text).width;
}
function tileFit(name, size, inner, nameFont = "600 12px") {
  const whole = textWidth(name, nameFont) <= inner;
  const cut = !whole && name.length > 6 && textWidth(`${name.slice(0, 6)}…`, nameFont) <= inner;
  return { name: whole || cut, size: (whole || cut) && textWidth(size, "400 12px") <= inner };
}
function tileText(t, name, size, extra, fit = { name: true, size: true }) {
  t.classList.toggle("bare", !fit.name);
  t.classList.toggle("nosz", fit.name && !fit.size);
  t.replaceChildren(el("b", null, name), el("span", "sz", size));
  if (extra) t.append(extra);
}
function tipFor(t, name, text) {
  const tip = $("burst-tip");
  t.onpointermove = (e) => {
    const rect = t.closest(".ice-wrap").getBoundingClientRect();
    tip.hidden = false;
    tip.replaceChildren(el("b", null, name), document.createTextNode(text));
    tip.style.left = `${Math.max(0, Math.min(e.clientX - rect.left + 14, rect.width - 220))}px`;
    tip.style.top = `${e.clientY - rect.top + 16}px`;
  };
}
// One tile's classes, text and actions for its place in the layout.
function iceDress(t, b, data, width) {
  const measure = measureOf(data);
  const total = measure(data.node) || 1;
  const px = b.w * width;
  const item = b.item;
  const inner = px - 2 - 16;
  const cls = ["tile", b.root ? "root" : `d${b.d}`];
  if (b.rest) cls.push("rest");
  if (b.span > 1) cls.push("chain");
  if (item?.kind === "f") cls.push("file");
  if (item?.kind === "s" || item?.kind === "x") cls.push("locked");
  if (!b.root && px - 2 < TILE_MIN) cls.push("tiny");
  if (!b.root && fadesOut(data, item)) cls.push("dim");
  const hue = b.branch ? hueFor(b.branch) : null;
  if (!b.root && !b.rest && hue === null) cls.push("plain");
  t.className = cls.join(" ");
  t.style.setProperty("--th", hue ?? 85);
  t.dataset.path = b.rest || b.merged ? "" : item.path;
  t.dataset.alias = b.chain ? b.chain.at(-1).path : "";
  t.onpointermove = null;
  t.onpointerenter = null;
  t.onpointerleave = null;
  t.removeAttribute("aria-hidden");
  if (b.merged) {
    // Drawn as part of the folder above it.
    t.replaceChildren();
    t.tabIndex = -1;
    t.setAttribute("aria-hidden", "true");
    t.onclick = null;
    return;
  }
  if (b.root) {
    const path = item.path;
    t.replaceChildren();
    if (path !== "/") t.append(icon(SPACE_ICONS.up));
    t.append(el("b", null, spName(path)), el("span", "sz", bytes(sized(item))));
    if (data.rings_by === "bytes") t.append(el("span", "note", "By on-disk size"));
    t.title = path === "/" ? "" : "Up one level";
    t.setAttribute("aria-label", path === "/" ? `${spName(path)}, ${bytes(sized(item))}` : `Up from ${spName(path)}`);
    t.onclick = () => path !== "/" && go("space", dirOf(path));
    t.tabIndex = path === "/" ? -1 : 0;
    return;
  }
  t.tabIndex = 0;
  if (b.rest) {
    tileText(t, "Smaller items", bytes(b.size), null, tileFit("Smaller items", bytes(b.size), inner));
    t.setAttribute("aria-label", `Smaller items, ${bytes(b.size)}`);
    t.title = "";
    t.onclick = null;
    t.tabIndex = -1;
    tipFor(t, "Smaller items", `${bytes(b.size)} · ${((100 * b.size) / total).toFixed(1)}%`);
    t.onpointerleave = () => ($("burst-tip").hidden = true);
    return;
  }
  const end = b.chain ? b.chain.at(-1) : item;
  const name = (b.chain || [item]).map((c) => spName(c.path)).join(" / ");
  tileText(t, name, bytes(sized(item)), null, tileFit(name, bytes(sized(item)), inner));
  const endBox = b.chain ? data.rings.flat().find((r) => r.parent === end.path) : null;
  const enters = end.kind === "d" && (b.chain ? !!endBox || b.d + b.span - 1 === 3 : b.kids || b.d === 3);
  t.setAttribute("aria-label", `${enters ? "Open" : "View"} ${name}, ${bytes(sized(item))}`);
  t.title = "";
  t.onclick = () => (enters ? enter(end.path) : detail(end.path).catch((e) => notice(e.message)));
  const share = ((100 * measure(item)) / total).toFixed(1);
  const du = data.rings_by === "bytes" ? ` · on disk ${bytes(item.bytes)}, ${share}% of on disk` : item.attributed_bytes !== null && item.bytes > sized(item) ? ` · ${share}% · on disk ${bytes(item.bytes)}` : ` · ${share}%`;
  tipFor(t, name, `${bytes(sized(item))}${du}`);
  t.onpointerenter = () => hover(item.path, true);
  t.onpointerleave = () => hover(item.path, false);
}
// Tiles are keyed by path across fetches, so going into a folder or up out
// of it moves them: the view is a linear zoom on the partition.
function icicle(data, before, still) {
  const box = $("ice");
  if (ice.drawn !== "ice") {
    box.replaceChildren();
    ice.els.clear();
    Object.assign(ice, { layout: null, root: null, drawn: "ice" });
  }
  box.style.height = `${iceHeight()}px`;
  const width = box.clientWidth;
  if (!width) return;
  const layout = iceLayout(data);
  const prev = ice.layout,
    from = ice.root,
    here = data.node.path;
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const animate = !!prev && !still && !reduced;
  let toOld = null,
    toNew = null;
  if (animate && from && from !== here) {
    if (prev.has(here)) {
      // Into a folder: it widens to the full row, the rest slides away.
      const p = prev.get(here);
      toNew = (q) => ({ ...q, x: (q.x - p.x) / p.w, w: q.w / p.w, d: q.d - p.d });
      toOld = (q) => ({ ...q, x: p.x + q.x * p.w, w: q.w * p.w, d: q.d + p.d });
    } else {
      // Up: the folder left narrows into its place among its siblings.
      let anchor = from;
      while (anchor !== "/" && !layout.has(anchor)) anchor = dirOf(anchor);
      if (layout.has(anchor) && (anchor !== here || isUnder(from, here))) {
        const a = layout.get(anchor);
        const extra = depthOf(from) - depthOf(anchor);
        toNew = (q) => ({ ...q, x: a.x + q.x * a.w, w: q.w * a.w, d: q.d + a.d + extra });
        toOld = (q) => ({ ...q, x: (q.x - a.x) / a.w, w: q.w / a.w, d: q.d - a.d - extra });
      }
    }
  }
  box.classList.toggle("still", !animate);
  const refocus = document.activeElement && box.contains(document.activeElement) && !layout.has(document.activeElement.dataset.key);
  for (const [key, b] of layout) {
    let t = ice.els.get(key);
    if (!t) {
      t = el("button", "tile");
      t.type = "button";
      t.dataset.key = key;
      box.append(t);
      ice.els.set(key, t);
      if (animate) icePlace(t, toOld ? toOld(b) : b, width, false);
    }
    iceDress(t, b, data, width);
  }
  for (const [key, t] of ice.els) {
    if (layout.has(key)) continue;
    ice.els.delete(key);
    t.classList.add("gone");
    t.tabIndex = -1;
    t.setAttribute("aria-hidden", "true");
    t.onclick = null;
    if (animate && toNew && prev.has(key)) icePlace(t, toNew(prev.get(key)), width, false);
    else t.style.opacity = "0";
    if (animate) setTimeout(() => t.remove(), ICE_MS + 60);
    else t.remove();
  }
  if (animate) box.getBoundingClientRect(); // new tiles start where they were placed
  for (const [key, b] of layout) icePlace(ice.els.get(key), b, width, true);
  Object.assign(ice, { layout, root: here, width });
  if (refocus) ice.els.get(here)?.focus({ preventScroll: true });
  if (!animate) requestAnimationFrame(() => box.classList.remove("still"));
}
/* Squarified treemap (Bruls, Huizing & van Wijk 2000): rows of tiles laid
   along the shorter side, each row kept while it improves the worst ratio. */
function squarify(data, x, y, w, h) {
  const sum = data.reduce((s, d) => s + d.v, 0);
  if (!sum || w <= 0 || h <= 0) return [];
  const scale = (w * h) / sum;
  const items = data.map((d) => ({ d, a: d.v * scale })).sort((p, q) => q.a - p.a);
  const out = [];
  const worst = (row, len) => {
    const s = row.reduce((t, i) => t + i.a, 0);
    const most = Math.max(...row.map((i) => i.a)),
      least = Math.min(...row.map((i) => i.a));
    return Math.max((len * len * most) / (s * s), (s * s) / (len * len * least));
  };
  const lay = (row) => {
    const s = row.reduce((t, i) => t + i.a, 0);
    if (w >= h) {
      const rw = s / h;
      let yy = y;
      for (const i of row) {
        const rh = i.a / rw;
        out.push({ ...i, x, y: yy, w: rw, h: rh });
        yy += rh;
      }
      x += rw;
      w -= rw;
    } else {
      const rh = s / w;
      let xx = x;
      for (const i of row) {
        const rw = i.a / rh;
        out.push({ ...i, x: xx, y, w: rw, h: rh });
        xx += rw;
      }
      y += rh;
      h -= rh;
    }
  };
  let row = [];
  for (const it of items) {
    const len = Math.min(w, h);
    if (!row.length || worst([...row, it], len) <= worst(row, len)) row.push(it);
    else {
      lay(row);
      row = [it];
    }
  }
  if (row.length) lay(row);
  return out;
}
// The folder's children as a treemap: click shows, double-click goes in.
function treemap(data) {
  const box = $("ice");
  box.classList.add("still");
  ice.els.clear();
  Object.assign(ice, { layout: null, root: null, drawn: "map" });
  box.style.height = "";
  const width = box.clientWidth,
    height = box.clientHeight;
  ice.width = width;
  if (!width) return;
  const measure = measureOf(data);
  const total = measure(data.node) || 1;
  const items = data.children.filter((k) => k.kind !== "x" && measure(k) > 0).map((k) => ({ v: measure(k), k }));
  const rest = measure(data.node) - items.reduce((a, i) => a + i.v, 0);
  if (!data.filter && rest > total * 0.002) items.push({ v: rest, rest: true });
  if (!items.length) return box.replaceChildren(empty(data.filter ? `No ${categoryName(data.filter).toLowerCase()} items here` : "Nothing in this folder reaches 16 MiB"));
  const tiles = squarify(items, 0, 0, width, height).map((r) => {
    const t = el("button", "tile map");
    t.type = "button";
    const k = r.d.k;
    Object.assign(t.style, { left: `${r.x + 1}px`, top: `${r.y + 1}px`, width: `${Math.max(1, r.w - 2)}px`, height: `${Math.max(1, r.h - 2)}px` });
    if (r.w - 2 < TILE_MIN || r.h < 40) t.classList.add("tiny");
    else if (r.w < 150) t.classList.add("narrow");
    const inner = r.w - 2 - 20;
    if (r.d.rest) {
      t.classList.add("rest");
      t.tabIndex = -1;
      tileText(t, "Smaller items", bytes(rest), null, tileFit("Smaller items", bytes(rest), inner, "600 13px"));
      t.setAttribute("aria-label", `Smaller items, ${bytes(rest)}`);
      t.dataset.path = "";
      tipFor(t, "Smaller items", `${bytes(rest)} · ${((100 * rest) / total).toFixed(1)}%`);
      t.onpointerleave = () => ($("burst-tip").hidden = true);
      return t;
    }
    const hue = hueFor(k.path);
    if (hue === null) t.classList.add("plain");
    t.style.setProperty("--th", hue ?? 85);
    if (k.kind === "f") t.classList.add("file");
    if (k.kind === "s") t.classList.add("locked");
    if (fadesOut(data, k)) t.classList.add("dim");
    t.dataset.path = k.path;
    const name = spName(k.path);
    const d = k.delta;
    const moved = d !== null && d !== undefined && Math.abs(d) >= 2 ** 20;
    const fit = tileFit(name, bytes(sized(k)), inner - (moved && r.w >= 150 ? 48 : 0), "600 13px");
    tileText(t, name, bytes(sized(k)), moved ? el("em", `dl ${d > 0 ? "up" : "down"}`, bytes(d, true)) : null, fit);
    t.setAttribute("aria-label", `${name}, ${bytes(sized(k))}${k.kind === "d" ? ", double-click to open" : ""}`);
    tipFor(t, name, `${bytes(sized(k))} · ${((100 * measure(k)) / total).toFixed(1)}%`);
    t.onpointerenter = () => hover(k.path, true);
    t.onpointerleave = () => hover(k.path, false);
    t.onclick = () => detail(k.path).catch((e) => notice(e.message));
    t.ondblclick = () => k.kind === "d" && enter(k.path);
    t.onkeydown = (e) => {
      if (e.key === "Enter" && e.shiftKey && k.kind === "d") enter(k.path);
    };
    return t;
  });
  box.replaceChildren(...tiles);
  requestAnimationFrame(() => box.classList.remove("still"));
}
// The open item: outlined among the tiles, its ancestors underlined.
function selectTiles(path) {
  for (const t of $("ice").querySelectorAll(".tile")) {
    const p = t.dataset.path;
    const root = t.classList.contains("root");
    t.setAttribute("aria-selected", String(!!path && (p === path || t.dataset.alias === path) && !root));
    t.classList.toggle("anc", !!path && !!p && !root && isUnder(path, p));
  }
  for (const row of $("kids").querySelectorAll(".kid")) row.classList.toggle("selected", !!path && row.dataset.path === path);
}
function hover(path, on) {
  const box = $("ice");
  box.classList.toggle("hovering", on);
  for (const t of box.querySelectorAll(".tile")) t.classList.toggle("hot", on && !!t.dataset.path && (t.dataset.path === path || isUnder(t.dataset.path, path)));
  for (const row of $("kids").querySelectorAll(".kid")) row.classList.toggle("hot", on && row.dataset.path === path);
  if (!on) $("burst-tip").hidden = true;
}
for (const b of $("space-mode").querySelectorAll("button"))
  b.onclick = () => {
    state.spaceMode = b.dataset.mode;
    try {
      localStorage.setItem("diskline.spaceMode", state.spaceMode);
    } catch {}
    if (spaceData) chart(spaceData, null, true);
    else pressed("space-mode", "mode", state.spaceMode);
  };
// Redraw at the new width (the panel opening or the window resizing), still.
new ResizeObserver(() => {
  if (state.view !== "space" || !spaceData) return;
  const box = $("ice");
  if (box.clientWidth && box.clientWidth !== ice.width) chart(spaceData, null, true);
}).observe($("ice"));
// The share bar: attributed size in the row's color, lighter where deleting it
// frees nothing (copies elsewhere keep it), and a dashed tail for the copies
// du also counts.
function shareBar(attributed, frees, du, total, color) {
  const share = el("div", "share"),
    fill = el("i", "own");
  fill.style.width = `${(100 * attributed) / total}%`;
  fill.style.background = color;
  if (frees !== null && frees !== undefined && attributed > 0 && frees < 0.99 * attributed) {
    const kept = el("b", "kept");
    kept.style.left = `${(100 * Math.max(0, frees)) / attributed}%`;
    fill.append(kept);
  }
  share.append(fill);
  if (du > attributed) {
    const tail = el("i", "copies");
    tail.style.width = `${(100 * (du - attributed)) / total}%`;
    share.append(tail);
  }
  return share;
}
// Attributed size, with du beneath it when clones make du clearly larger.
function sizeCell(attributed, du) {
  const cell = el("span", "size", bytes(attributed));
  if (du - attributed >= Math.max(2 ** 20, 0.01 * du)) cell.append(el("small", "du", `on disk ${bytes(du)}`));
  return cell;
}
// What deleting it frees, shown only where that differs from its size.
function freesCell(frees, attributed) {
  const differs = frees !== null && frees !== undefined && frees < 0.99 * attributed;
  const cell = el("span", "frees-cell", differs ? bytes(frees) : "");
  if (!differs) cell.classList.add("all");
  return cell;
}
const WINDOW_SHORT = { "1h": "1h", "24h": "24h", "7d": "7d", "30d": "30d" };
function kids(data) {
  const host = $("kids");
  const total = sized(data.node) || 1;
  const end = Math.floor(Date.now() / 1000),
    start = end - WINDOWS[data.window];
  const denied = data.children.filter((k) => k.kind === "x");
  const listed = data.children.filter((k) => k.kind !== "x");
  const limit = state.expanded === data.node.path ? Infinity : 30;
  const shown = listed.slice(0, limit);
  const hiddenBytes = listed.slice(limit).reduce((a, k) => a + sized(k), 0);
  $("kids-title").textContent = `In ${spName(data.node.path)}`;
  $("kids-count").textContent = listed.length ? count(listed.length) : "";
  $("delta-head").textContent = WINDOW_SHORT[data.window] || data.window;
  const rows = shown.map((k) => {
    const row = el("div", "kid");
    row.dataset.path = k.path;
    const hue = hueFor(k.path);
    row.style.setProperty("--th", hue ?? 85);
    if (hue === null) row.classList.add("plain");
    if (k.kind === "f") row.classList.add("file");
    const hit = el("button", "kid-hit");
    hit.type = "button";
    hit.setAttribute("aria-label", `${k.kind === "d" ? "Open" : "View"} ${spName(k.path)}`);
    const locked = k.kind === "s" || k.kind === "x";
    if (!locked) hit.title = `Size ${bytes(sized(k))} · on disk ${bytes(k.bytes)} · would free ${bytes(k.exclusive_bytes)}`;
    hit.onclick = () => (k.kind === "d" ? enter(k.path) : k.kind === "f" ? detail(k.path).catch((e) => notice(e.message)) : null);
    const main = el("div", "kid-main"),
      title = el("div", "kid-title");
    if (locked) title.append(icon(ICONS.lock));
    title.append(el("span", "name", spName(k.path)));
    if (k.kind === "d") title.append(el("span", "chev", "›"));
    if (k.label) title.append(labelTag(k));
    if (k.kind === "f") title.append(el("span", "tag", "File"));
    if (k.kind === "s") title.append(el("span", "tag", "Locked"));
    if (k.kind === "x") title.append(el("span", "tag", "No access"));
    if (k.certainty) title.append(sure(k));
    main.append(title, shareBar(sized(k), k.exclusive_bytes, k.attributed_bytes === null ? 0 : k.bytes, total, "var(--tone)"));
    const deltaCell = el("span", "chip-cell");
    deltaCell.append(locked ? el("span", "chip flat", "") : chip(k.delta, k.new, undefined, k.delta_bound));
    const sparkCell = el("span", "spark-cell");
    if (k.kind === "d" || k.kind === "f") {
      const sb = el("button", "spark-btn");
      sb.type = "button";
      sb.title = "History";
      sb.setAttribute("aria-label", `History of ${spName(k.path)}`);
      sb.append(spark(k.spark, start, end));
      sb.onclick = (e) => {
        e.stopPropagation();
        detail(k.path).catch((err) => notice(err.message));
      };
      sparkCell.append(sb);
    }
    const actCell = el("span", "act-cell");
    if (k.kind === "d") {
      const cb = el("button", "row-copy");
      cb.type = "button";
      cb.title = "Copy agent prompt";
      cb.setAttribute("aria-label", `Copy agent prompt for ${spName(k.path)}`);
      cb.append(icon(SPACE_ICONS.copy));
      cb.onclick = (e) => {
        e.stopPropagation();
        askAgent(k.path, sized(k), k.delta, data.window, cb);
      };
      actCell.append(cb);
    }
    if (k.deletable) {
      const box = el("input", "pick");
      box.type = "checkbox";
      box.checked = state.picked.has(k.path);
      box.setAttribute("aria-label", `Select ${spName(k.path)}`);
      box.onchange = () => {
        if (box.checked) state.picked.set(k.path, { bytes: sized(k), kind: k.kind });
        else state.picked.delete(k.path);
        row.classList.toggle("picked", box.checked);
        tray();
      };
      actCell.append(box);
      row.classList.toggle("picked", box.checked);
    }
    row.append(
      hit,
      main,
      locked ? el("span", "size") : sizeCell(sized(k), k.bytes),
      locked ? el("span", "frees-cell") : freesCell(k.exclusive_bytes, sized(k)),
      deltaCell,
      sparkCell,
      actCell,
    );
    row.onpointerenter = () => hover(k.path, true);
    row.onpointerleave = () => hover(k.path, false);
    return row;
  });
  // Items under 16 MiB together. Their Frees is the folder's minus the listed
  // items', so it also holds copies shared between items, freed only together.
  const otherSize = data.other_attributed_bytes ?? data.other_bytes;
  if ((otherSize > 0 || data.other_bytes > 0 || data.other_exclusive_bytes > 0) && !data.filter) {
    const row = el("div", "kid other");
    const main = el("div", "kid-main"),
      title = el("div", "kid-title");
    title.append(el("span", "name", data.other_bytes > 0 ? "Smaller items" : "Shared between items"));
    const du = data.other_attributed_bytes === null ? 0 : data.other_bytes;
    main.append(title, shareBar(otherSize, data.other_exclusive_bytes, du, total, "var(--line2)"));
    row.append(main, sizeCell(otherSize, data.other_bytes), freesCell(data.other_exclusive_bytes, otherSize), el("span", "chip-cell"), el("span", "spark-cell"), el("span", "act-cell"));
    row.title = `Items under ${bytes(16 * 2 ** 20)} · on disk ${bytes(data.other_bytes)} · Would free adds copies the items above share, freed only when all go`;
    rows.push(row);
  }
  if (denied.length && !data.filter) {
    const row = el("div", "kid other");
    const main = el("div", "kid-main"),
      title = el("div", "kid-title");
    title.append(icon(ICONS.lock), el("span", "name", `${counted(denied.length, "folder")} not readable`));
    main.append(title);
    row.append(main, el("span", "size"), el("span", "frees-cell"), el("span", "chip-cell"), el("span", "spark-cell"), el("span", "act-cell"));
    row.title = denied.map((k) => spName(k.path)).join(", ");
    rows.push(row);
  }
  if (listed.length > limit) {
    const more = el("button", "more", `${counted(listed.length - limit, "more item")} · ${bytes(hiddenBytes)}`);
    more.type = "button";
    more.onclick = () => {
      state.expanded = data.node.path;
      kids(data);
    };
    rows.push(more);
  }
  const none = data.filter ? `No ${categoryName(data.filter).toLowerCase()} items here` : "Nothing in this folder reaches 16 MiB";
  host.replaceChildren(...(rows.length ? rows : [empty(none)]));
  tray();
}

/* ---------- agent prompt ---------- */
// One click copies a read-only Diskline investigation for the user's own agent.
const WINDOW_WORDS = { "1h": "hour", "24h": "24 hours", "7d": "7 days", "30d": "30 days" };
function promptPath(path) {
  return path === "/" ? "/" : disp(path);
}
function agentPrompt(path, size, delta, window) {
  const where = promptPath(path);
  const machine = state.platform === "linux" ? "this machine" : "my Mac";
  const grew = delta !== null && delta !== undefined && Math.abs(delta) >= 2 ** 20 ? ` It changed ${bytes(delta, true)} in the last ${WINDOW_WORDS[window] || window}.` : "";
  return `Use the Diskline MCP tools to investigate why ${where} takes ${bytes(size)} on ${machine}.${grew}

1. refresh_folder on ${where}, so the numbers are current; go on once folder_history shows node.updated at or after its at.
2. explain_path on ${where}: what it is and which app owns it.
3. folder_sizes and largest_files under ${where}: where the space is, two levels down.
4. folder_history and folder_changes for ${where}: when it grew, and in which subfolders.
5. top_writers: which processes are writing there now.
6. cleanup_targets and preview_cleanup: what could be freed safely, with preview numbers only.

Stay read-only: do not delete, move, trash, or run any cleanup rule. Reply with the top 5 consumers, the cause of any growth, an estimate of what is safe to free, and the exact command you would suggest for me to run.`;
}
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const area = el("textarea", "copy-area");
    area.value = text;
    area.setAttribute("readonly", "");
    document.body.append(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {}
    area.remove();
    return ok;
  }
}
const toastBox = el("div", "dl-toast");
toastBox.setAttribute("role", "status");
toastBox.setAttribute("aria-live", "polite");
document.body.append(toastBox);
let toastTimer;
function toast(text, sub, ok = true) {
  toastBox.replaceChildren();
  if (ok) toastBox.append(icon(SPACE_ICONS.check));
  toastBox.append(el("span", null, text));
  if (sub) toastBox.append(el("span", "mono", sub));
  toastBox.classList.add("on");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastBox.classList.remove("on"), 2600);
}
// Copies the prompt; the button, if any, says Copied for a moment.
async function askAgent(path, size, delta, window, buttonEl) {
  const ok = await copyText(agentPrompt(path, size, delta, window));
  toast(ok ? "Prompt copied" : "Copy failed", ok ? promptPath(path) : null, ok);
  if (ok && buttonEl) {
    buttonEl.classList.add("copied");
    const label = buttonEl.querySelector(".lbl");
    const glyph = () => buttonEl.querySelector("svg");
    if (label) label.textContent = "Copied";
    glyph()?.replaceWith(icon(SPACE_ICONS.check));
    clearTimeout(buttonEl.copiedTimer);
    buttonEl.copiedTimer = setTimeout(() => {
      buttonEl.classList.remove("copied");
      if (label) label.textContent = "Copy agent prompt";
      glyph()?.replaceWith(icon(SPACE_ICONS.copy));
    }, 1800);
  }
  return ok;
}
// ⌘K: prompts for the open folder and its three largest folders.
(window.dlPalette ||= []).push(() => {
  const data = spaceData;
  if (!data) return [];
  const rows = [data.node, ...data.children.filter((k) => k.kind === "d" && sized(k) > 0).slice(0, 3)];
  return rows.map((r) => ({
    group: "Ask agent",
    label: `Copy prompt: ${promptPath(r.path)}`,
    hint: bytes(sized(r)),
    run: () => askAgent(r.path, sized(r), r.delta, data.window),
  }));
});

/* ---------- refresh one folder ---------- */
// Folders being re-read: path → when the monitor accepted the request. A
// refresh is done once the folder's updated time reaches it, or it is gone.
const refreshes = new Map();
const REFRESH_WAIT = 15 * 60 * 1000;
function canRefresh(node) {
  return !!node && node.kind !== "f" && node.path !== "/";
}
function refreshing(button, on) {
  button.classList.toggle("busy", on);
  button.disabled = on;
  const label = button.querySelector(".lbl");
  if (label) label.textContent = on ? "Refreshing" : "Refresh";
}
async function refreshFolder(path) {
  if (refreshes.has(path)) return;
  let at;
  try {
    ({ at } = await api("/api/refresh", { path }));
  } catch (error) {
    return notice(error.message);
  }
  refreshes.set(path, at);
  const shown = () => !$("drawer").hidden && $("drawer").dataset.path === path;
  if (shown()) refreshing($("d-refresh"), true);
  setTimeout(() => refreshStatus().catch(() => {}), 1500);
  const until = Date.now() + REFRESH_WAIT;
  let node, done = false;
  while (!done && Date.now() < until) {
    await new Promise((r) => setTimeout(r, 2000));
    try {
      node = (await api(`/api/history?path=${encodeURIComponent(path)}&days=1`)).node;
      done = !node || node.updated >= at;
    } catch {}
  }
  refreshes.delete(path);
  toast(done ? "Refreshed" : "Still waiting for the scanner", promptPath(path), done);
  if (state.view === "space") await space().catch(() => {});
  if (shown()) await detail(path, true).catch(() => {});
}
// ⌘K: refresh the open folder.
(window.dlPalette ||= []).push(() => {
  const node = state.view === "space" ? spaceData?.node : null;
  if (!canRefresh(node)) return [];
  return [{ group: "Actions", label: `Refresh ${promptPath(node.path)}`, hint: refreshes.has(node.path) ? "Refreshing" : "This folder", run: () => refreshFolder(node.path) }];
});

/* ---------- move to Trash ---------- */
function tray() {
  const bar = $("tray");
  const n = state.picked.size;
  bar.hidden = !n || state.view !== "space";
  if (!n) return;
  const total = [...state.picked.values()].reduce((a, p) => a + (p.bytes || 0), 0);
  $("tray-label").textContent = `${counted(n, "item")} selected · ${bytes(total)}`;
}
$("tray-clear").onclick = () => {
  state.picked.clear();
  for (const box of $("kids").querySelectorAll(".pick")) box.checked = false;
  for (const row of $("kids").querySelectorAll(".kid.picked")) row.classList.remove("picked");
  tray();
};
$("tray-trash").onclick = () => work($("tray-trash"), () => confirmTrash([...state.picked.keys()]));
let trashToken = null;
async function confirmTrash(paths, keep, expected) {
  const plan = await api("/api/trash/preview", keep ? { paths, keep, expected } : { paths });
  trashToken = plan.token;
  const ok = plan.items.filter((i) => i.ok);
  // Recorded size, or the size measured now for items the scanner has not recorded.
  const sizeOf = (i) => i.bytes ?? i.explain?.size?.allocated;
  const total = ok.reduce((sum, i) => sum + (sizeOf(i) || 0), 0);
  const frees = plan.explain?.frees != null ? ` · would free about ${bytes(plan.explain.frees)}` : "";
  $("trash-total").textContent = `${counted(ok.length, "item")} · ${bytes(total)}${frees}`;
  $("trash-list").replaceChildren(
    ...plan.items.map((i) => {
      const line = el("div", `trash-item ${i.ok ? "" : "blocked"}`);
      const where = el("div", "trash-where");
      where.append(el("span", "name", spName(i.path)), el("span", "sub", disp(dirOf(i.path))));
      if (i.explain) where.append(explainLines(i.explain));
      line.append(icon(i.kind === "f" ? ICONS.file : ICONS.folder), where, el("span", "size", i.ok ? bytes(sizeOf(i)) : i.reason));
      return line;
    }),
  );
  const note = plan.explain?.note || plan.explain?.error || "";
  $("trash-note").textContent = note;
  $("trash-note").hidden = !note;
  $("trash-go").disabled = !trashToken;
  $("trash").showModal();
}
// What deleting an item frees and may lose. It informs; it never blocks the move.
function explainLines(e) {
  const box = el("div", "trash-explain");
  const s = e.size;
  const notes = [...e.notes];
  if (s.checked) {
    const share = s.frees < s.allocated ? ` of ${bytes(s.allocated)}` : "";
    box.append(el("div", "frees", `Would free about ${bytes(s.frees)}${share}`));
  } else if (notes.length) {
    box.append(el("div", "note", notes.shift()));
  }
  for (const w of e.warnings) box.append(el("div", "warn", w));
  if (notes.length) box.title = notes.join("\n");
  return box;
}
$("trash-go").onclick = () =>
  work($("trash-go"), async () => {
    const done = await api("/api/trash", { token: trashToken });
    trashToken = null;
    $("trash").close();
    for (const r of done.results) if (r.status === "trashed") state.picked.delete(r.path);
    if (done.results.some((r) => r.status === "trashed" && r.path === $("drawer").dataset.path)) $("drawer").hidden = true;
    const skipped = done.results.filter((r) => r.status !== "trashed");
    notice(`Moved ${counted(done.trashed, "item")} to the Trash${skipped.length ? `. ${counted(skipped.length, "item")} skipped: ${skipped[0].reason}` : ""}`);
    tray();
    if (state.view === "agent") agentClaims().catch(() => {});
    for (const delay of [2500, 9000]) setTimeout(() => state.view === "space" && space().catch(() => {}), delay);
    if (state.view === "rules") dups().catch(() => {});
  });

/* ---------- detail drawer ---------- */
// The folder panel: docked beside the chart when there is room, a drawer
// otherwise. Parts the page does not carry are added here once.
(() => {
  const share = el("div", "d-share");
  share.id = "d-share";
  $("d-size").after(share);
  const agentBtn = el("button", "ghost pill quiet d-agent");
  agentBtn.id = "d-agent";
  agentBtn.type = "button";
  agentBtn.title = "Copy a read-only Diskline prompt for your agent";
  agentBtn.append(icon(SPACE_ICONS.copy), el("span", "lbl", "Copy agent prompt"));
  $("d-open").className = "ghost pill";
  $("d-open").prepend(icon(SPACE_ICONS.open));
  $("d-copy").className = "ghost pill quiet";
  const refreshBtn = el("button", "ghost pill quiet d-refresh");
  refreshBtn.id = "d-refresh";
  refreshBtn.type = "button";
  refreshBtn.title = "Re-read this folder now";
  refreshBtn.append(icon(SPACE_ICONS.refresh), el("span", "lbl", "Refresh"));
  $("d-copy").before(refreshBtn);
  $("d-trash").className = "ghost pill risky";
  $("d-open").parentElement.prepend($("d-open"), agentBtn);
  $("d-chart").className = "d-hist";
  $("space-split").append($("drawer"));
})();
// The three sizes, each a bar against du (the largest) and what it is on hover.
const SIZES = [
  ["Size", "attributed_bytes", "Each block on disk once; copies charged to the original"],
  ["On disk", "bytes", "Every copy in full (du); changes and history follow it"],
  ["Would free", "exclusive_bytes", "What deleting it frees"],
];
// Linux has no clones: du equals Size, and Frees leaves out hard-linked files
// with links outside.
const LINUX_SIZES = [
  ["Size", "attributed_bytes", "Allocated blocks; a hard-linked file is split between its links. Same as du: Linux has no clones"],
  ["Would free", "exclusive_bytes", "What deleting it frees: a hard-linked file once all its links are inside"],
];
function sizes(node) {
  const host = $("d-sizes");
  host.hidden = !node || !["d", "f"].includes(node.kind);
  if (host.hidden) return;
  const most = Math.max(node.bytes, 1);
  // Only the sizes known; one alone says no more than the number above.
  const known = SIZES.filter(([, key]) => node[key] !== null && node[key] !== undefined);
  host.hidden = known.length < 2;
  host.replaceChildren(
    ...known.map(([name, key, meaning]) => {
      const value = node[key];
      const row = el("div", `d-measure ${key === "bytes" ? "du" : key === "exclusive_bytes" ? "frees" : "own"}`);
      const bar = el("span", "d-bar"),
        fill = el("i");
      fill.style.width = `${(100 * value) / most}%`;
      bar.append(fill);
      row.append(el("span", "kicker", name), bar, el("b", null, bytes(value)));
      row.title = meaning;
      return row;
    }),
  );
}
// One bar a day for 30 days: what the history recorded at the end of each day.
function histBars(host, series, node, coverage) {
  const end = Math.floor(Date.now() / 1000);
  const days = Array.from({ length: 30 }, (_, i) => end - (29 - i) * 86400);
  const values = days.map((t, i) => (i === 29 && node ? node.bytes : coverage && t < coverage ? null : stepAt(series, t)));
  const known = values.filter((v) => v !== null);
  host.replaceChildren();
  if (known.length < 2) return (host.hidden = true);
  host.hidden = false;
  const low = Math.min(...known),
    high = Math.max(...known);
  const first = known[0],
    last = known.at(-1);
  const head = el("div", "d-hist-head");
  head.append(el("span", null, "30 days"));
  if (Math.abs(last - first) >= 2 ** 20) head.append(el("span", last > first ? "up" : "down", bytes(last - first, true)));
  const bars = el("div", "d-bars");
  bars.setAttribute("role", "img");
  bars.setAttribute("aria-label", `On disk over 30 days, ${bytes(first)} to ${bytes(last)}`);
  days.forEach((t, i) => {
    const v = values[i];
    const bar = el("i", v === null ? "none" : "");
    bar.style.height = v === null ? "2px" : `${6 + (high === low ? 22 : (46 * (v - low)) / (high - low))}px`;
    bar.title = v === null ? `${timeLabel(t, true)} · not recorded` : `${timeLabel(t, true)} · on disk ${bytes(v)}`;
    bars.append(bar);
  });
  host.append(head, bars);
}
async function detail(path, auto = false) {
  if (!auto) state.peekClosed = false;
  const data = await latest("detail", `/api/history?path=${encodeURIComponent(path)}&days=30`);
  if (!data || (auto && state.peekClosed)) return;
  const drawer = $("drawer");
  const node = data.node;
  drawer.hidden = false;
  drawer.dataset.path = path;
  const kind = !node ? "No longer exists" : node.kind === "f" ? "File" : node.kind === "d" ? "Folder" : "Protected";
  $("d-kind").textContent = trail(path);
  $("d-name").textContent = spName(path);
  $("d-path").textContent = disp(path);
  $("d-path").hidden = true;
  const size = $("d-size");
  size.replaceChildren();
  if (node) {
    const [number, unit] = bytes(sized(node)).split(" ");
    size.append(document.createTextNode(number), el("small", null, unit));
  } else size.textContent = "—";
  // Share of the folder shown, else what kind of item it is.
  const here = spaceData?.node;
  const shareOf = here && node && isUnder(path, here.path) && sized(here) ? `${((100 * sized(node)) / sized(here)).toFixed(1)}% of ${spName(here.path)}` : null;
  $("d-share").textContent = shareOf ? `${kind} · ${shareOf}` : kind;
  sizes(node);
  const end = Math.floor(Date.now() / 1000);
  // History is by Size (attributed); the server pairs each window's ends.
  const series = data.points;
  const deltas = {};
  $("d-deltas").replaceChildren(
    ...["24h", "7d", "30d"].flatMap((w) => {
      const box = el("div");
      const at = end - WINDOWS[w];
      const change = data.deltas?.[w];
      let text = null,
        cls = "";
      if (change) {
        const d = change.delta;
        deltas[w] = d;
        text = Math.abs(d) < 2 ** 20 ? "≈ 0" : `${change.bound ? "≤ " : ""}${bytes(d, true)}`;
        cls = Math.abs(d) < 2 ** 20 ? "" : d > 0 ? "up" : "down";
        if (change.bound) box.title = "Start recorded only by du (clones in full): at most what its subfolders changed and what it holds directly";
      } else if (!data.coverage || data.coverage > at) {
        text = "Recording";
        cls = "faint";
      } else if (node && node.first_seen > at) text = "New";
      if (text === null) return [];
      box.append(el("span", "kicker", WINDOW_SHORT[w]), el("b", cls, text));
      return [box];
    }),
  );
  $("d-deltas").hidden = !$("d-deltas").childElementCount;
  labelPanel(path, data);
  histBars($("d-chart"), node ? [...series, [end, sized(node)]] : series, node, data.coverage);
  const facts = $("d-facts");
  facts.replaceChildren();
  // Known values only.
  const fact = (k, v, show = v !== null && v !== undefined) => show && facts.append(el("dt", null, k), el("dd", null, v));
  if (node) {
    if (node.kind === "d") {
      fact("Files", count(node.files), node.files !== null && node.files !== undefined);
      fact("Folders", count(node.dirs), node.dirs !== null && node.dirs !== undefined);
      if (node.unreadable) fact("Unreadable", count(node.unreadable));
    }
    if (node.mtime) fact("Modified", timeLabel(node.mtime));
    if (node.first_seen) fact("Tracked since", timeLabel(node.first_seen));
    if (node.updated) fact("Updated", ago(node.updated));
  }
  facts.hidden = !facts.childElementCount;
  $("d-trash").hidden = !data.deletable;
  $("d-trash").onclick = () => work($("d-trash"), () => confirmTrash([path]));
  const refreshBtn = $("d-refresh");
  refreshBtn.hidden = !canRefresh(node);
  refreshing(refreshBtn, refreshes.has(path));
  refreshBtn.onclick = () => refreshFolder(path);
  $("d-open").hidden = !node || node.kind !== "d" || path === state.path;
  $("d-open").onclick = () => {
    if (!docked()) drawer.hidden = true;
    go("space", path);
  };
  $("d-copy").onclick = () =>
    work($("d-copy"), async () => {
      const ok = await copyText(path);
      toast(ok ? "Path copied" : "Copy failed", ok ? disp(path) : null, ok);
    });
  // The prompt: real folders only, with the change over the Space window,
  // as the list shows it when the folder is listed.
  const agentBtn = $("d-agent");
  const canAsk = !!node && node.kind === "d";
  agentBtn.hidden = !canAsk;
  if (canAsk) {
    const listed = spaceData && [spaceData.node, ...spaceData.children].find((k) => k.path === path);
    const window = listed ? spaceData.window : state.spaceWindow;
    const delta = listed ? listed.delta : (deltas[window] ?? null);
    agentBtn.onclick = () => askAgent(path, sized(node), delta, window, agentBtn);
  }
  selectTiles(path);
}
// The label covering the open item; folders get Add, Edit and Remove.
function labelPanel(path, data) {
  const host = $("d-label");
  const { current, here } = data.label || {};
  host.replaceChildren();
  if (current) {
    const card = el("div", "label-card");
    const top = el("div", "label-top");
    top.append(el("span", `who-badge ${current.source}`, sourceOf(current)[0]), el("span", "tag", categoryName(current.category)));
    if (current.path !== path) top.append(el("span", "label-from", `from ${disp(current.path)}`));
    card.append(top, el("div", "label-name", current.label));
    if (current.note) card.append(el("div", "label-note", current.note));
    host.append(card);
  }
  if (!data.labelable) {
    host.hidden = !current;
    return;
  }
  host.hidden = false;
  const actions = el("div", "label-actions");
  actions.append(button(here ? "Edit label" : current ? "Replace label" : "Add label", "ghost", () => labelForm(path, here || current)));
  if (here)
    actions.append(
      button("Remove", "ghost", async () => {
        await api("/api/label/remove", { path });
        notice("Label removed");
        await afterLabel(path);
      }),
    );
  host.append(actions);
}
async function labelForm(path, current) {
  const host = $("d-label");
  const field = (text, input) => {
    const label = el("label", null, text);
    label.append(input);
    return label;
  };
  const name = Object.assign(el("input"), { required: true, maxLength: 48, value: current?.label || "", placeholder: "What it is for" });
  const pick = el("select");
  for (const c of await categories()) {
    const option = el("option", null, `${categoryName(c.key)} · ${c.label}`);
    option.value = c.key;
    pick.append(option);
  }
  pick.value = current?.category || "cache";
  const note = Object.assign(el("input"), { maxLength: 240, value: current?.note || "", placeholder: "Optional" });
  const save = el("button", "primary", "Save");
  const actions = el("div", "dialog-actions");
  actions.append(button("Cancel", "ghost", () => detail(path)), save);
  const form = el("form", "label-form");
  form.append(field("Label", name), field("Category", pick), field("Note", note), actions);
  form.onsubmit = (e) => {
    e.preventDefault();
    work(save, async () => {
      await api("/api/label", { path, label: name.value, category: pick.value, note: note.value || null });
      notice("Label saved");
      await afterLabel(path);
    });
  };
  host.hidden = false;
  host.replaceChildren(form);
  name.focus();
}
async function afterLabel(path) {
  if (state.view === "space") await space();
  else if (state.view === "changes") await changes();
  await detail(path);
}
$("d-close").onclick = () => {
  $("drawer").hidden = true;
  state.peekClosed = true;
  selectTiles(null);
};
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("drawer").hidden && !document.querySelector("dialog[open]")) $("d-close").click();
});
function reveal(path) {
  state.pendingDetail = path;
  go("space", dirOf(path));
}

/* ---------- changes ---------- */
// One period (1h 24h 7d 30d, or Now: folders with file events in the last
// hour), All / Grew / Freed, a Label menu, and free space over the period.
// Changes: what moved free space from the start of the period to now, as aligned bars. Each listed
// folder appears once, by the change it alone explains: its change less that of the listed
// folders inside it (hierarchical heavy hitters), so a parent and its children are never counted
// twice. Space no folder explains, the other volumes and the remainder (changes under 8 MiB,
// and where sizes and samples disagree) close the bridge, so the rows add up to the change in
// free space. Amounts are in free-space terms: freed is +, used is −.
async function changes() {
  const data = await latest("changes", `/api/changes?window=${state.changeWindow}`);
  if (!data) return;
  scanStatus(data.scan);
  const end = Math.floor(Date.now() / 1000);
  const free = data.free_delta ?? data.summary?.free_delta ?? null;
  $("change-legend").replaceChildren(bridgeLegend());
  const head = $("change-head");
  const host = $("sources");
  if (!data.baseline || free === null) {
    head.replaceChildren();
    return host.replaceChildren(empty(!data.baseline ? "Shown after the first scan" : `Samples don't reach back ${data.window} yet`));
  }
  const steps = bridgeSteps(data, free);
  changesData = data;
  changeRules = null;
  head.replaceChildren(...bridgeHead(data, free, steps));
  host.replaceChildren(...bridgeRows(steps, free, data, end - WINDOWS[data.window], end));
  // A Used row open before the refresh stays open.
  const open = [...host.querySelectorAll("button.br-row[data-path]")].find((r) => r.dataset.path === state.changeOpen);
  if (open) open.click();
  else state.changeOpen = null;
}
let changesData = null;
let changeRules = null;
const BRIDGE_FLOOR = 8 * 2 ** 20; // what the service lists from
// The nearest listed folder above a path, or null.
function listedAbove(path, listed) {
  for (let p = dirOf(path); p && p !== "/"; p = dirOf(p)) if (listed.has(p)) return p;
  return listed.has("/") && path !== "/" ? "/" : null;
}
function bridgeSteps(data, free) {
  const scanned = data.sources.filter((x) => !x.synthetic && x.path);
  const listed = new Map(scanned.map((x) => [x.path, x]));
  const own = new Map(scanned.map((x) => [x.path, x.delta]));
  const inner = new Set();
  for (const x of scanned) {
    const up = listedAbove(x.path, listed);
    if (!up) continue;
    own.set(up, own.get(up) - x.delta);
    inner.add(up);
  }
  const cleaned = cleanedBy(data);
  const synthetic = data.sources.filter((x) => x.synthetic);
  // A row needs half a percent of everything that changed, and 8 MiB; the rest goes to Smaller changes.
  const gross = [...own.values(), ...synthetic.map((x) => x.delta)].reduce((a, d) => a + Math.abs(d), 0);
  const floor = Math.max(BRIDGE_FLOOR, gross * 0.005);
  const steps = [];
  for (const x of scanned) {
    const d = own.get(x.path);
    if (Math.abs(d) < floor) continue;
    steps.push({ x, v: -d, rest: inner.has(x.path), sure: x.certainty, rule: -d > 0 ? cleaned(x.path) : null });
  }
  for (const x of synthetic) if (Math.abs(x.delta) >= floor) steps.push({ x, v: -x.delta, sure: x.certainty });
  const other = free - steps.reduce((a, s) => a + s.v, 0);
  if (Math.abs(other) >= BRIDGE_FLOOR) steps.push({ other: true, v: other, sure: "unknown", floor });
  // Freed first, largest first, unknown causes last; then used the same way. The running total
  // then rises by everything freed and falls by everything used.
  const rank = (s) => (s.v > 0 ? 0 : 2) + (s.sure === "unknown" ? 1 : 0);
  return steps.sort((a, b) => rank(a) - rank(b) || Math.abs(b.v) - Math.abs(a.v));
}
// The rule whose runs in the period freed space where this folder is:
// the folder is inside one of its folders. Custom rules have no fixed folders and are not matched.
function cleanedBy(data) {
  const scopes = new Map((data.scopes || []).map((s) => [s.id, s.paths || []]));
  const runs = new Map();
  for (const r of data.cleaned || []) {
    const got = runs.get(r.rule_id) || { ...r, bytes: 0, paths: scopes.get(r.scope) || [] };
    got.bytes += r.bytes;
    runs.set(r.rule_id, got);
  }
  return (path) => {
    const shown = disp(path);
    const under = (a, b) => a === b || a.startsWith(b + "/");
    for (const r of runs.values()) if (r.paths.some((p) => under(shown, p))) return r;
    return null;
  };
}
function bridgeName(s) {
  if (s.other) return "Smaller changes";
  return changeName(s.x);
}
function bridgeSub(s) {
  if (s.other) return `Under ${bytes(s.floor)} each, and where sizes and samples differ`;
  if (s.x.synthetic) return changeSub(s.x);
  return s.x.change === "churn" ? disp(changeDir(s.x)) : disp(s.x.path);
}
function bridgeLegend() {
  const host = el("div", "br-legend");
  for (const [level, label] of [["measured", "Measured"], ["estimate", "Estimate"], ["unknown", "Cause unknown"]]) host.append(el("i", `br-sw ${level}`), el("span", null, label));
  host.title = "How sure each amount is. Hover a row for what Diskline saw.";
  return host;
}
function bridgeHead(data, free, steps) {
  const cur = data.storage;
  const gained = steps.filter((s) => s.v > 0).reduce((a, s) => a + s.v, 0);
  const used = steps.filter((s) => s.v < 0).reduce((a, s) => a + s.v, 0);
  const parts = [];
  const big = el("div", "br-big");
  if (cur) {
    big.append(el("span", null, bytes(cur.free - free).replace(/ \w+$/, "")), el("span", "arrow", "→"), el("span", null, bytes(cur.free).replace(/ \w+$/, "")), el("small", null, bytes(cur.free).split(" ").pop()));
    big.title = `Free ${timeLabel(data.baseline)} → now`;
  } else big.append(el("span", null, bytes(free, true)));
  const lead = el("div", "br-lead");
  lead.append(el("span", "br-k", "Free"), big);
  parts.push(lead);
  for (const [v, word, cls] of [[used, "used", "neg"], [gained, "freed", "pos"]]) {
    const kv = el("div", "br-kv");
    kv.append(el("b", cls, bytes(v, true)), el("span", null, word));
    parts.push(kv);
  }
  if (cur?.total) {
    const cap = el("div", "br-cap");
    const line = (label, f) => {
      const row = el("div", "br-cr");
      const bar = el("div", "br-cb");
      const fill = el("i");
      fill.style.width = `${((cur.total - f) / cur.total) * 100}%`;
      bar.append(fill);
      row.append(el("span", null, label), bar, el("b", null, `${Math.round(((cur.total - f) / cur.total) * 100)}%`));
      row.title = `${bytes(cur.total - f)} used, ${bytes(f)} free of ${bytes(cur.total)}`;
      return row;
    };
    cap.append(line("Then", cur.free - free), line("Now", cur.free), el("div", "br-cax", `Used of ${bytes(cur.total)}`));
    parts.push(cap);
  }
  return parts;
}
// Axis ticks every 1, 2 or 5 × a power of ten GiB (MiB under 1 GiB).
function bridgeTicks(lo, hi) {
  const unit = hi - lo >= 2 ** 30 ? 2 ** 30 : 2 ** 20;
  const raw = (hi - lo) / unit / 5;
  const p = 10 ** Math.floor(Math.log10(raw || 1));
  const step = ([1, 2, 5, 10].find((m) => m * p >= raw) || 10) * p * unit;
  const ticks = [];
  for (let t = Math.ceil(lo / step) * step; t <= hi + 1; t += step) ticks.push(t);
  return ticks;
}
// When a row changed: the steps of its size history that moved it the way it went, the biggest
// three that each did at least a fifth of it; the one biggest step otherwise.
function stepTimes(x, start) {
  const pts = x?.spark || [];
  const found = [];
  for (let i = 1; i < pts.length; i++) {
    const step = pts[i][1] - pts[i - 1][1];
    if (pts[i][0] > start && Math.sign(step) === Math.sign(x.delta) && Math.abs(step) >= Math.abs(x.delta) / 5) found.push([pts[i][0], Math.abs(step)]);
  }
  if (!found.length) {
    const at = x ? changedAt(x) : null;
    return at && at > start ? [at] : [];
  }
  return found.sort((a, b) => b[1] - a[1]).slice(0, 3).map(([t]) => t);
}
function whenStrip(times, start, end) {
  const host = el("span", "br-when");
  for (const t of times) {
    const tick = el("i");
    tick.style.left = `${Math.min(100, Math.max(0, ((t - start) / (end - start)) * 100))}%`;
    tick.title = timeLabel(t);
    host.append(tick);
  }
  return host;
}
function bridgeRows(steps, free, data, start, end) {
  // Every bar starts at the same edge, on one scale: the biggest change with a known cause fills
  // the track. A bigger remainder runs off the end, its amount still in figures.
  const known = steps.filter((s) => s.sure !== "unknown");
  const most = Math.max(2 ** 20, ...(known.length ? known : steps).map((s) => Math.abs(s.v)));
  const pct = (v) => Math.min(100, (Math.abs(v) / most) * 100);
  const rows = [];
  // The axis, and the period along the time column.
  const axis = el("div", "br-row br-axis");
  const ticks = el("span", "br-track");
  for (const t of bridgeTicks(0, most)) {
    const tick = el("span", null, t === 0 ? "0" : bytesShort(t));
    tick.style.left = `${pct(t)}%`;
    ticks.append(tick);
  }
  const period = el("span", "br-when-ax");
  period.append(el("span", null, timeLabel(start, data.window !== "1h" && data.window !== "24h")), el("span", null, "now"));
  axis.append(el("span"), ticks, period);
  rows.push(axis);
  // What used space comes first: that is what someone short of space came to find.
  for (const [word, sign] of [["Used", -1], ["Freed", 1]]) {
    const group = steps.filter((s) => Math.sign(s.v) === sign);
    if (!group.length) continue;
    const sum = el("div", "br-row br-sum");
    const name = el("span", "br-name");
    name.append(el("b", null, word), el("span", sign > 0 ? "pos" : "neg", bytes(group.reduce((a, s) => a + s.v, 0), true)));
    sum.append(name, el("span"), el("span"));
    rows.push(sum);
    for (const s of group) rows.push(bridgeRow(s, pct, start, end));
  }
  return rows;
}
function barLabel(v, pct, strong) {
  const text = el("span", `br-v ${strong ? "" : v > 0 ? "pos" : "neg"}`, bytes(v, true));
  return text;
}
function bridgeRow(s, pct, start, end) {
  const clickable = !s.other;
  const row = el(clickable ? "button" : "div", `br-row${s.other ? " other" : ""}`);
  if (clickable) row.type = "button";
  row.setAttribute("role", "listitem");
  const name = el("span", "br-name");
  name.append(el("b", null, bridgeName(s)));
  if (s.rest) name.append(el("span", "chip flat", "rest"));
  if (s.x && !s.x.synthetic) {
    const tag = kindTag(s.x);
    if (tag) name.append(tag);
  }
  name.append(el("small", null, bridgeSub(s)));
  if (s.rule) {
    const link = el("span", "chip br-rule", `${s.rule.name} →`);
    link.title = `Cleanup rule “${s.rule.name}” freed ${bytes(s.rule.bytes)} in this period`;
    link.onclick = (e) => {
      e.stopPropagation();
      location.hash = `#rules=${encodeURIComponent(s.rule.scope)}`;
    };
    name.append(link);
  }
  if (s.x?.label && !s.rule) name.append(labelTag(s.x));
  const track = el("span", "br-track");
  const bar = el("i", `br-bar ${s.v > 0 ? "pos" : "neg"} ${s.sure || "unknown"}`);
  bar.style.width = `${Math.max(0.3, pct(s.v))}%`;
  if (pct(s.v) >= 100 && s.sure === "unknown") bar.classList.add("over");
  const value = barLabel(s.v, pct, false);
  value.style.left = `calc(${pct(s.v)}% + 6px)`;
  track.append(bar, value);
  row.append(name, track, whenStrip(stepTimes(s.x, start), start, end));
  const what = s.other ? bridgeSub(s) : s.x.synthetic ? changeName(s.x) : disp(s.x.path);
  const how = s.x?.basis ? `\n${SURE[s.x.certainty] || ""} · ${s.x.basis}` : "";
  const rest = s.rest ? `\nWhat is left after the folders listed inside it (${bytes(-s.x.delta, true)} in all)` : "";
  row.title = `${what} · ${bytes(s.v, true)} free space${rest}${how}`;
  if (usedOpens(s)) {
    row.dataset.path = s.x.path;
    row.setAttribute("aria-expanded", "false");
    row.onclick = () => toggleUsed(row, s, pct, start, end);
  } else if (clickable) row.onclick = () => openChange(s.x);
  return row;
}
// A Used folder or file opens in place; everything else goes where it lives.
function usedOpens(s) {
  return s.v < 0 && s.x && !s.x.synthetic && s.x.path && s.x.kind !== "gone" && s.x.change !== "churn" && s.x.change !== "moved";
}
function toggleUsed(row, s, pct, start, end) {
  const next = row.nextElementSibling;
  const wasOpen = next?.classList.contains("br-more");
  for (const p of row.parentElement.querySelectorAll(".br-more")) p.remove();
  for (const r of row.parentElement.querySelectorAll("button.br-row[aria-expanded]")) r.setAttribute("aria-expanded", "false");
  if (wasOpen) return (state.changeOpen = null);
  state.changeOpen = s.x.path;
  row.setAttribute("aria-expanded", "true");
  row.after(usedPanel(s, pct, start, end));
}
const under = (a, b) => a === b || a.startsWith(b + "/");
// The rule whose folders hold a path, or that empties a folder inside it.
function ruleFor(path, scopes, rules) {
  const shown = disp(path);
  const paths = (r) => [...(scopes.find((x) => x.id === r.scope)?.paths || []), ...(r.root ? [disp(r.root)] : [])];
  for (const r of rules) if (paths(r).some((p) => under(shown, p))) return { rule: r };
  for (const r of rules) {
    const inside = paths(r).find((p) => under(p, shown));
    if (inside) return { rule: r, inside };
  }
  return null;
}
// What grew inside, when it grew, whether a rule keeps it down, and what to do next.
function usedPanel(s, pct, start, end) {
  const x = s.x;
  const data = changesData;
  const panel = el("div", "br-more");
  const inside = el("div", "br-more-in");
  const when = el("div", "br-row br-more-row");
  when.append(el("span", "br-k", "When"), growthLine(x, start, end), el("span"));
  const acts = el("div", "br-row br-more-row br-more-acts");
  const ruleCell = el("span", "br-more-rule");
  const buttons = el("span", "br-more-btns");
  acts.append(ruleCell, buttons, el("span"));
  // An estimate's history mixes ways of measuring, so its line would not show when it grew.
  panel.append(inside, ...(x.certainty === "estimate" ? [] : [when]), acts);
  const delta = x.delta;
  const window = data.window;
  const askBtn = el("button", "ghost", "Ask agent");
  askBtn.onclick = () => askAgent(x.path, sized(x), delta, window);
  const draftBtn = el("button", "ghost", "Draft a rule");
  draftBtn.onclick = async () => {
    const ok = await copyText(rulePrompt(x.path, delta, window));
    toast(ok ? "Prompt copied" : "Copy failed", ok ? "Paste it to your agent: it drafts the rule, turned off" : null, ok);
  };
  const trashBtn = el("button", "danger", "Move to Trash");
  trashBtn.hidden = true;
  trashBtn.onclick = () => work(trashBtn, () => confirmTrash([x.path]));
  buttons.append(draftBtn, trashBtn, askBtn);
  // Rules and the folder's own listing arrive after the panel opens.
  (async () => {
    changeRules ||= api("/api/rules").then((r) => r.rules).catch(() => []);
    const found = ruleFor(x.path, data.scopes || [], await changeRules);
    if (found) {
      const r = found.rule;
      const link = el("span", `chip br-rule${r.enabled ? "" : " off"}`, `${r.name}${r.enabled ? "" : " · off"} →`);
      link.title = found.inside ? `Cleans ${found.inside} inside it` : `Cleans this folder`;
      link.onclick = (e) => {
        e.stopPropagation();
        location.hash = `#rules=${encodeURIComponent(r.scope)}`;
      };
      ruleCell.append(link);
      if (!found.inside) draftBtn.remove();
    } else ruleCell.append(el("span", "br-k", "No rule"));
  })();
  (async () => {
    const kind = x.kind === "f" ? "file" : "dir";
    const got = await api(kind === "dir" ? `/api/space?path=${encodeURIComponent(x.path)}&window=${window}` : `/api/history?path=${encodeURIComponent(x.path)}&days=1`).catch(() => null);
    if (!got || !panel.isConnected) return;
    trashBtn.hidden = !(kind === "dir" ? got.node?.deletable : got.deletable);
    if (kind !== "dir") return;
    // Each subfolder's own growth: less what grew in folders listed on their own rows.
    const listed = new Map(data.sources.filter((k) => !k.synthetic && k.path).map((k) => [k.path, k]));
    const rows = [];
    for (const c of got.children) {
      if (dirOf(c.path) !== x.path || listed.has(c.path) || !(c.delta > 0)) continue;
      let own = c.delta;
      for (const k of listed.values()) if (under(k.path, c.path) && listedAbove(k.path, listed) === x.path) own -= k.delta;
      if (own >= BRIDGE_FLOOR) rows.push([c, own]);
    }
    rows.sort((a, b) => b[1] - a[1]);
    for (const [c, own] of rows.slice(0, 5)) {
      const row = el("button", "br-row br-more-row br-sub");
      row.type = "button";
      const name = el("span", "br-name");
      name.append(el("b", null, base(c.path)));
      const tag = kindTag(c);
      if (tag) name.append(tag);
      const track = el("span", "br-track");
      const bar = el("i", "br-bar neg measured");
      bar.style.width = `${Math.max(0.3, pct(own))}%`;
      const value = barLabel(-own, pct, false);
      value.style.left = `calc(${pct(own)}% + 6px)`;
      track.append(bar, value);
      row.append(name, track, whenStrip(stepTimes(c, start), start, end));
      row.title = `${disp(c.path)} · ${bytes(-own, true)} free space`;
      row.onclick = () => reveal(c.path);
      inside.append(row);
    }
  })();
  return panel;
}
// Size over the period as a step line, with the biggest steps marked.
function growthLine(x, start, end) {
  const host = el("span", "br-track br-line");
  const pts = (x.spark || []).filter((p) => p[0] >= start);
  const before = (x.spark || []).filter((p) => p[0] < start).at(-1);
  if (before) pts.unshift([start, before[1]]);
  if (pts.length < 2) return host.append(el("span", "br-k", "No samples in this period")), host;
  const lo = Math.min(...pts.map((p) => p[1])),
    hi = Math.max(...pts.map((p) => p[1]), lo + 1);
  const X = (t) => ((t - start) / (end - start)) * 1000;
  const Y = (v) => 34 - ((v - lo) / (hi - lo)) * 30;
  let d = `M${X(pts[0][0])},${Y(pts[0][1])}`;
  for (const [t, v] of pts.slice(1)) d += `H${X(t)}V${Y(v)}`;
  d += `H${X(end)}`;
  const chart = svg("svg", { viewBox: "0 0 1000 36", preserveAspectRatio: "none", "aria-hidden": "true" });
  chart.append(svg("path", { d, "vector-effect": "non-scaling-stroke" }));
  host.append(chart);
  for (const t of stepTimes(x, start)) {
    const mark = el("span", "br-line-at", timeLabel(t, end - start > 86400));
    mark.style.left = `${(X(t) / 1000) * 100}%`;
    host.append(mark);
  }
  host.title = `${bytes(lo)} to ${bytes(hi)} on disk over the period`;
  return host;
}
function rulePrompt(path, delta, window) {
  const where = promptPath(path);
  const grew = delta ? ` It grew ${bytes(delta)} in the last ${WINDOW_WORDS[window] || window}.` : "";
  return `Use the Diskline MCP tools to draft a cleanup rule that keeps ${where} from growing back.${grew}

1. explain_path and folder_history on ${where}: what writes there and how it grows.
2. cleanup_targets: whether a built-in target already covers it.
3. draft_cleanup_rule: what to delete, how old it must be, and how often to run.
4. preview_cleanup on the draft: what it would free now.

The rule must stay turned off: do not enable it, run it, or delete anything. Reply with the rule and its preview numbers; I will turn it on myself.`;
}
// When a change happened: the time of its biggest step the same way in its
// size history; null when there is no history (moves, replacements, hidden space).
function changedAt(x) {
  const pts = x.spark || [];
  if (!pts.length) return null;
  if (pts.length === 1) return pts[0][0];
  let at = null,
    most = 0;
  for (let i = 1; i < pts.length; i++) {
    const step = pts[i][1] - pts[i - 1][1];
    if (Math.sign(step) === Math.sign(x.delta) && Math.abs(step) > most) {
      most = Math.abs(step);
      at = pts[i][0];
    }
  }
  return at;
}

/* ---------- rules ---------- */
// Rules asked to run now. The service runs them through its scheduler (same checks, caps and locks)
// and keeps each in its queue until the run has finished; the card shows Running while it is there.
const runningRules = new Set();
// The outcome of a run asked for here, kept on its card: the page notice is out of sight when the card is far down.
const lastRuns = new Map();
const RUN_WAIT_MS = 35 * 60 * 1000; // a command may take 30 minutes
function runText(run) {
  const freed = run.freed ? `freed ${bytes(run.freed)}` : "";
  if (run.outcome === "failed") return `failed · ${shortReason(run.reason)}`;
  if (run.outcome === "held") return [freed, shortReason(run.reason)].filter(Boolean).join(" · ");
  if (run.outcome === "skipped") return `skipped · ${run.reason}`;
  if (run.outcome === "checked") return run.reason || "nothing to free";
  return freed || "nothing to free";
}
async function runRule(rule) {
  const before = rulesData.last_runs?.[rule.id]?.ts || 0;
  await api("/api/cleanup/run", { rule_id: rule.id });
  await watchRun(rule, before);
}
// Waits until the service's queue no longer holds the rule, then reads its latest finished run.
async function watchRun(rule, before) {
  runningRules.add(rule.id);
  if (state.view === "rules") await rules();
  const started = Date.now();
  while (runningRules.has(rule.id)) {
    await new Promise((done) => setTimeout(done, 2000));
    const data = await api("/api/rules").catch(() => null);
    if (data && !data.queued.includes(rule.id)) {
      const run = data.last_runs[rule.id];
      if (run && run.ts > before) {
        lastRuns.set(rule.id, { kind: run.outcome, text: runText(run), ts: run.ts });
        notice(`${rule.name}: ${runText(run)}`);
      } else notice(`${rule.name} did not run: it was paused or changed`);
      runningRules.delete(rule.id);
    } else if (Date.now() - started > RUN_WAIT_MS) {
      notice(`${rule.name} is still running; History shows the result`);
      runningRules.delete(rule.id);
    }
  }
  if (state.view === "rules") await rules();
  refreshStatus().catch(() => {});
}
// The Cleanup list (Linear-style): rules grouped Failing / Scheduled / Off under sticky headers,
// actions on the chosen row, on hover and on focus, and a panel on the right for the chosen rule.
// Numbers come only from the service: what each rule's latest runs freed (last_runs, history) and
// what its next run could free (estimate_bytes, worked out from the candidates its preview lists;
// null when the service cannot tell, shown as —). Nothing here is guessed.
const RULE_GROUPS = [
  ["fail", "Failing"],
  ["on", "Scheduled"],
  ["off", "Off"],
];
const RULE_STATE = { fail: "Failing", on: "Scheduled", off: "Off", run: "Running…" };
const RULE_PATHS = {
  eye: ["M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8z", "M10 8a2 2 0 1 1-4 0 2 2 0 0 1 4 0z"],
  play: ["M5 3.5v9l7-4.5z"],
};
const RUN_ROWS = new Set(["ran", "removed", "trashed", "held", "failed", "checked", "skipped"]);
const FREED_ROWS = new Set(["ran", "removed", "trashed", "held"]);
// selected: undefined until the person picks (the first failing rule shows), null once closed.
const ruleView = { filter: "all", selected: undefined, anchor: null, agents: null };
let ruleMenu = null;
function ruleStatus(kind) {
  const s = svg("svg", { viewBox: "0 0 14 14", class: `st ${kind}`, "aria-hidden": "true" });
  if (kind === "fail") s.append(svg("circle", { cx: 7, cy: 7, r: 6, class: "st-fill" }), svg("path", { d: "M7 3.8v3.8", class: "st-mark" }), svg("circle", { cx: 7, cy: 10, r: 0.9, class: "st-dot" }));
  else if (kind === "off") s.append(svg("circle", { cx: 7, cy: 7, r: 5.5, class: "st-ring" }));
  else s.append(svg("circle", { cx: 7, cy: 7, r: 5.5, class: "st-ring" }), svg("circle", { cx: 7, cy: 7, r: 2.6, class: "st-core" }));
  return s;
}
function ruleIcon(name) {
  const s = svg("svg", { viewBox: "0 0 16 16", "aria-hidden": "true", class: `ri ri-${name}` });
  if (name === "more") for (const cx of [4, 8, 12]) s.append(svg("circle", { cx, cy: 8, r: 1.1 }));
  else for (const d of RULE_PATHS[name]) s.append(svg("path", { d }));
  return s;
}
function shortAgo(ts) {
  const s = Date.now() / 1000 - ts;
  if (s < 90) return "now";
  if (s < 3600) return `${Math.round(s / 60)} min`;
  if (s < 86400) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86400)} d`;
}
function ruleScope(rule) {
  return rulesData.scopes.find((s) => s.id === rule.scope);
}
function ruleKindOf(rule, scope) {
  return rule.scope === "custom" ? "files" : scope?.kind || "files";
}
// What a rule's next run could free: "~4.2 GiB", "0 B", or null when unknown.
function couldText(value) {
  if (value === null || value === undefined) return null;
  return value ? `~${bytes(value)}` : bytes(0);
}
// The sum of the known estimates of a list of rules, or null when none is known.
function couldSum(list) {
  const known = list.filter((r) => r.estimate_bytes !== null && r.estimate_bytes !== undefined);
  return known.length ? known.reduce((a, r) => a + r.estimate_bytes, 0) : null;
}
// Why a rule's estimate is missing, or how old it is.
function couldNote(rule, scope) {
  if (rule.estimate_bytes !== null && rule.estimate_bytes !== undefined) return `From a preview ${ago(rule.estimate_at)}`;
  if (!rule.estimate_at) return "Not worked out yet";
  if (ruleKindOf(rule, scope) === "command") return "Unknown: the tool decides what to delete and offers no dry run";
  return "Unknown right now";
}
// The row's short form: a command's first two words; the folder as it is.
function ruleShort(rule, scope) {
  const where = ruleWhere(rule, scope);
  return scope?.kind === "command" && rule.scope !== "custom" ? where.split(" ").slice(0, 2).join(" ") : where;
}
// "keeps 30 d" where the rule counts days; null for commands that do not.
function keepsText(rule, scope) {
  return ruleKindOf(rule, scope) !== "command" || scope?.uses_days ? `keeps ${rule.days} d` : null;
}
// Where a rule acts: its command, or the folder it cleans.
function ruleWhere(rule, scope) {
  if (rule.scope === "custom") return "~/" + rule.root;
  if (!scope) return rule.scope;
  return scope.kind === "command" ? scope.command : scope.where.split(" · ")[0];
}
// The service's weekday 0 is Monday.
const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const WEEKDAY_NAMES = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
// How often a rule runs: "Every 3 h", "Daily 03:00", "Mondays 09:00", "Manual".
function scheduleText(rule) {
  if (rule.frequency === "manual") return "Manual";
  if (rule.frequency === "daily") return `Daily ${rule.at_time}`;
  if (rule.frequency === "weekly") return `${WEEKDAY_NAMES[rule.weekday]}s ${rule.at_time}`;
  return rule.every_hours === 1 ? "Every hour" : `Every ${rule.every_hours} h`;
}
// The same, inside a sentence.
function schedulePhrase(rule) {
  if (rule.frequency === "manual") return "only when you run it";
  if (rule.frequency === "daily") return `daily at ${rule.at_time}`;
  if (rule.frequency === "weekly") return `on ${WEEKDAY_NAMES[rule.weekday]}s at ${rule.at_time}`;
  return rule.every_hours === 1 ? "every hour" : `every ${rule.every_hours} hours`;
}
// The conditions that must all hold at run time.
function ruleConditions(rule) {
  const list = [];
  if (rule.below_gib) list.push(`Free < ${rule.below_gib} GiB`);
  if (rule.on_ac) list.push("On AC power");
  if (rule.idle_min) list.push(`Idle ${rule.idle_min} min`);
  if (rule.above_gib) list.push(`Target > ${rule.above_gib} GiB`);
  return list;
}
function runTitle(rule) {
  const conds = ruleConditions(rule);
  return conds.length ? `Run once now · only when ${conds.join(", ")}` : "Run once now";
}
// When an enabled rule runs next, in a few words: "Due", "in 3 h", "Tomorrow 03:00", "Mon 09:00".
function nextText(rule) {
  if (rule.frequency === "manual") return "Manual";
  if (!rule.next_run) return "—";
  const s = rule.next_run - Date.now() / 1000;
  if (s < 300) return "Due";
  if (s < 3600) return `in ${Math.round(s / 60)} min`;
  if (rule.frequency === "every") return s < 36 * 3600 ? `in ${Math.round(s / 3600)} h` : `in ${Math.round(s / 86400)} d`;
  const at = new Date(rule.next_run * 1000);
  const days = Math.round((new Date(at).setHours(0, 0, 0, 0) - new Date().setHours(0, 0, 0, 0)) / 86400000);
  const time = timeLabel(rule.next_run, false);
  if (days === 0) return `Today ${time}`;
  if (days === 1) return `Tomorrow ${time}`;
  if (days < 7) return `${WEEKDAYS[(at.getDay() + 6) % 7]} ${time}`;
  return timeLabel(rule.next_run);
}
// How a rule stands now: running (asked here or in another tab), failing, scheduled or off.
function ruleState(rule) {
  const fail = rule.enabled && (rulesData.failing || []).find((f) => f.id === rule.id);
  const busy = runningRules.has(rule.id);
  return { fail, busy, kind: busy ? "run" : fail ? "fail" : rule.enabled ? "on" : "off" };
}
// The rule's recent runs, oldest first, from the history rows (one run writes one timestamp)
// and its latest run. A failing streak the history no longer holds is filled from failing().
function ruleRuns(rule, fail) {
  const runs = new Map();
  for (const item of rulesData.history || []) {
    if (item.rule_id !== rule.id || !RUN_ROWS.has(item.status)) continue;
    const run = runs.get(item.ts) || { ts: item.ts, freed: 0, failed: false, ok: false };
    if (FREED_ROWS.has(item.status)) run.freed += item.bytes || 0;
    if (item.status === "failed") run.failed = true;
    else run.ok = true;
    runs.set(item.ts, run);
  }
  const last = rulesData.last_runs?.[rule.id];
  if (last && !runs.has(last.ts)) runs.set(last.ts, { ts: last.ts, freed: last.freed, failed: last.outcome === "failed", ok: last.outcome !== "failed" });
  let list = [...runs.values()].sort((a, b) => a.ts - b.ts);
  if (fail) {
    const before = list.filter((r) => r.ts < fail.since && (r.ok || !r.failed));
    const streak = Array.from({ length: Math.min(fail.runs, 12) }, () => ({ ts: null, freed: 0, failed: true, ok: false }));
    list = [...before, ...streak];
  }
  return list.slice(-12);
}
function runBars(runs, cls, tall) {
  const host = el("span", cls);
  const top = Math.max(1, ...runs.map((r) => r.freed));
  for (const r of runs) {
    const failed = r.failed && !r.ok;
    const bar = el("i", failed ? "f" : r.freed ? "" : "z");
    bar.style.height = `${failed || !r.freed ? 3 : 3 + (r.freed / top) * (tall - 3)}px`;
    bar.title = `${r.ts ? timeLabel(r.ts) + " · " : ""}${failed ? "failed" : r.freed ? `freed ${bytes(r.freed)}` : "nothing freed"}`;
    host.append(bar);
  }
  // Nothing freed in any run (a failing streak): a flat strip, not an empty chart.
  if (top === 1) host.classList.add("flat");
  host.setAttribute("role", "img");
  host.setAttribute("aria-label", runs.map((r) => (r.failed && !r.ok ? "failed" : bytes(r.freed))).join(", "));
  return host;
}
function iconButton(name, title, handler) {
  const b = el("button", "rib");
  b.type = "button";
  b.title = title;
  b.setAttribute("aria-label", title);
  b.append(ruleIcon(name));
  b.onclick = (e) => {
    e.stopPropagation();
    work(b, handler);
  };
  return b;
}
async function pauseRule(rule) {
  await api("/api/rule/pause", { rule_id: rule.id, version: rule.version });
  await rules();
}
async function deleteRule(rule) {
  if (!confirm(`Delete the rule “${rule.name}”? No files are deleted.`)) return;
  await api("/api/rule/delete", { rule_id: rule.id, version: rule.version });
  if (ruleView.selected === rule.id) ruleView.selected = null;
  await rules();
}
/* the ⋯ menu: Edit, Pause or Turn on, Delete */
function closeRuleMenu(focus) {
  if (!ruleMenu) return;
  const { node, opener } = ruleMenu;
  ruleMenu = null;
  node.remove();
  opener.setAttribute("aria-expanded", "false");
  if (focus && opener.isConnected) opener.focus();
}
function moreButton(rule) {
  const b = el("button", "rib");
  b.type = "button";
  b.title = "More";
  b.setAttribute("aria-label", `More for ${rule.name}`);
  b.setAttribute("aria-haspopup", "menu");
  b.setAttribute("aria-expanded", "false");
  b.append(ruleIcon("more"));
  b.onclick = (e) => {
    e.stopPropagation();
    if (ruleMenu?.opener === b) closeRuleMenu(true);
    else openRuleMenu(b, rule);
  };
  return b;
}
function openRuleMenu(opener, rule) {
  closeRuleMenu();
  const menu = el("div", "rmenu");
  menu.setAttribute("role", "menu");
  menu.setAttribute("aria-label", rule.name);
  const item = (label, handler, cls) => {
    const b = el("button", `rmenu-item${cls ? " " + cls : ""}`, label);
    b.type = "button";
    b.setAttribute("role", "menuitem");
    b.onclick = (e) => {
      e.stopPropagation();
      closeRuleMenu();
      work(null, handler);
    };
    return b;
  };
  menu.append(item("Edit", () => editRule(rule)));
  menu.append(rule.enabled ? item("Pause", () => pauseRule(rule)) : item("Turn on…", () => previewRule(rule.id)));
  menu.append(el("hr"), item("Delete", () => deleteRule(rule), "del"));
  document.body.append(menu);
  const at = opener.getBoundingClientRect();
  const below = at.bottom + 4 + menu.offsetHeight < innerHeight - 8;
  menu.style.top = `${below ? at.bottom + 4 : at.top - 4 - menu.offsetHeight}px`;
  menu.style.left = `${Math.max(8, Math.min(at.right - menu.offsetWidth, innerWidth - menu.offsetWidth - 8))}px`;
  ruleMenu = { node: menu, opener };
  opener.setAttribute("aria-expanded", "true");
  menu.onkeydown = (e) => {
    const items = [...menu.querySelectorAll("button")];
    const i = items.indexOf(document.activeElement);
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      closeRuleMenu(true);
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      items[(i + (e.key === "ArrowDown" ? 1 : items.length - 1)) % items.length].focus();
    } else if (e.key === "Tab") closeRuleMenu();
  };
  menu.querySelector("button").focus();
}
document.addEventListener("pointerdown", (e) => {
  if (ruleMenu && !ruleMenu.node.contains(e.target) && !ruleMenu.opener.contains(e.target)) closeRuleMenu();
});
document.addEventListener("scroll", () => closeRuleMenu(), true);
window.addEventListener("resize", () => closeRuleMenu());
// Esc closes the rule panel once no menu or dialog is open.
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || e.defaultPrevented || state.view !== "rules" || document.querySelector("dialog[open]")) return;
  if (ruleMenu) return closeRuleMenu(true);
  if (ruleView.selected) {
    const id = ruleView.selected;
    ruleView.selected = null;
    drawRules();
    focusRule(id);
  }
});
// Rows are drawn anew; keep the keyboard on the rule it was on.
function focusRule(id) {
  document.querySelector(`#rule-list .rrow[data-rule="${CSS.escape(id)}"]`)?.focus({ preventScroll: true });
}
function selectRule(id) {
  ruleView.selected = id;
  drawRules();
  focusRule(id);
}
function ruleRow(rule, most) {
  const scope = ruleScope(rule);
  const { fail, busy, kind } = ruleState(rule);
  const row = el("div", `rrow ${kind}`);
  row.tabIndex = 0;
  row.setAttribute("role", "listitem");
  row.dataset.anchor = rule.scope;
  row.dataset.rule = rule.id;
  row.setAttribute("aria-current", String(ruleView.selected === rule.id));
  row.setAttribute("aria-label", `${rule.name} · ${RULE_STATE[kind]}`);
  const name = el("span", "rrow-name");
  const keeps = keepsText(rule, scope);
  name.append(el("b", null, rule.name), el("small", "rrow-what", ruleWhat(rule, scope)));
  name.title = `${rule.name}\n${ruleWhere(rule, scope)}${keeps ? ` · ${keeps}` : ""}`;
  if (fail) {
    const why = el("span", "rrow-why", `${fail.runs}× failed · ${shortReason(fail.reason)}`);
    why.title = `${fail.reason}\nFailing since ${timeLabel(fail.since)}`;
    name.append(why);
  } else if (rule.enabled && rule.waiting && !busy) {
    const wait = el("span", "rrow-note wait", rule.waiting);
    wait.title = `Due · waiting: ${rule.waiting}`;
    name.append(wait);
  } else {
    const ran = !busy && lastRuns.get(rule.id);
    if (ran) {
      const note = el("span", `rrow-note ${ran.kind}`, ran.text);
      note.title = `Ran ${ago(ran.ts)} · ${ran.text}`;
      name.append(note);
    }
  }
  // Hover actions float over the Next column, so they take no width from the name.
  const acts = el("span", "rrow-acts");
  if (rule.enabled) {
    const run = iconButton("play", busy ? "Running…" : runTitle(rule), () => runRule(rule));
    run.disabled = busy;
    acts.append(run);
  }
  acts.append(iconButton("eye", "Preview", () => previewRule(rule.id)), moreButton(rule));
  // The next run: Running, Manual, Waiting for a condition, or a dot on the coming 24 hours.
  let when;
  if (busy) when = el("span", "rrow-when busy", "Running…");
  else if (!rule.enabled) when = el("span", "rrow-when off");
  else if (rule.frequency === "manual") when = el("span", "rrow-when", "Manual");
  else if (rule.waiting) {
    when = el("span", "rrow-when wait", "Waiting");
    when.title = `Due · waiting: ${rule.waiting}`;
  } else when = nextStrip([rule]);
  row.append(ruleStatus(kind), name, acts, ruleAmount(rule, scope, most), ruleLast(rule), when);
  row.onclick = (e) => {
    if (!e.target.closest("button")) selectRule(rule.id);
  };
  row.onkeydown = (e) => {
    if (e.target !== row) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      selectRule(rule.id);
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const rows = [...document.querySelectorAll("#rule-list .rrow")];
      rows[rows.indexOf(row) + (e.key === "ArrowDown" ? 1 : -1)]?.focus();
    }
  };
  return row;
}
function ruleProps(rule) {
  const scope = ruleScope(rule);
  const kind = ruleKindOf(rule, scope);
  const props = el("dl", "rp-props");
  const prop = (term, value, cls) => {
    const dd = el("dd", cls);
    if (value instanceof Node) dd.append(value);
    else dd.textContent = value;
    props.append(el("dt", null, term), dd);
    return dd;
  };
  if (kind !== "command" || scope?.uses_days) prop(kind === "folders" ? "Untouched for" : kind === "command" ? "Unused for" : "Older than", counted(rule.days, "day"));
  if (kind !== "command") prop("Max per run", kind === "folders" ? bytes(rule.cap_mib * 2 ** 20) : `${rule.cap_mib} MiB`);
  prop("Schedule", scheduleText(rule));
  if (!rule.enabled) prop("Next run", "Off");
  else if (rule.frequency === "manual") prop("Next run", "When you run it");
  else if (rule.waiting) prop("Next run", `Waiting · ${rule.waiting}`, "wait");
  else {
    const next = nextText(rule);
    prop("Next run", rule.frequency === "every" && next !== "Due" ? `${next} · ${timeLabel(rule.next_run)}` : next).title = timeLabel(rule.next_run);
  }
  const conds = ruleConditions(rule);
  if (conds.length) {
    const tags = el("span", "rp-tags");
    tags.append(...conds.map((c) => el("span", "tag", c)));
    prop("Runs when", tags);
  } else prop("Runs when", "Always");
  const last = rulesData.last_runs?.[rule.id];
  const lastLine = prop("Last run", rule.last_run ? timeLabel(rule.last_run) : "Never", last?.outcome === "failed" ? "bad" : "");
  if (last) {
    lastLine.textContent = `${timeLabel(last.ts)} · ${runText(last)}`;
    lastLine.title = last.reason || lastLine.textContent;
  }
  // Shown as the panel's big number when it is more than nothing; here otherwise.
  if (!rule.estimate_bytes) {
    const could = couldText(rule.estimate_bytes);
    const couldLine = prop("Could free", could ? `${could} · ${ago(rule.estimate_at)}` : "—", could ? "" : "none");
    couldLine.title = couldNote(rule, scope);
  }
  const recent = ruleRuns(rule, null).filter((r) => r.ts);
  const total = recent.reduce((a, r) => a + r.freed, 0);
  if (recent.length > 1 && total) prop("Freed, recent", `${bytes(total)} · ${counted(recent.length, "run")}`);
  for (const back of (rulesData.came_back || []).filter((b) => b.by === rule.name)) {
    const dd = prop("Came back", "", "grow");
    dd.append(sure(back), el("span", null, `${bytes(back.regrown, true)} · ${disp(back.path)}`));
    dd.title = back.message;
  }
  if (ruleView.agents !== null) prop("Agents", el("span", "tag", ruleView.agents ? "Can turn on" : "Preview & pause"));
  return props;
}
function rulePanel(rule) {
  const host = $("rule-panel");
  $("rules").classList.toggle("has-panel", !!rule);
  if (!rule) {
    host.hidden = true;
    return host.replaceChildren();
  }
  host.hidden = false;
  const scope = ruleScope(rule);
  const { fail, busy, kind } = ruleState(rule);
  const head = el("div", "rp-state");
  const close = el("button", "x", "×");
  close.type = "button";
  close.setAttribute("aria-label", "Close");
  close.onclick = () => {
    ruleView.selected = null;
    drawRules();
    focusRule(rule.id);
  };
  head.append(ruleStatus(kind), el("span", `rp-kind ${kind}`, fail ? `Failing · ${counted(fail.runs, "run")} in a row` : RULE_STATE[kind]), close);
  // What the rule does: a narrow list leaves it out of the row.
  const what = ruleWhat(rule, scope);
  const body = [head, el("h2", null, rule.name)];
  if (what && what !== rule.name) body.push(el("div", "rp-what", what));
  body.push(el("div", "rp-where", ruleWhere(rule, scope)));
  if (fail) {
    const box = el("div", "rp-error");
    box.append(el("b", null, shortReason(fail.reason)), el("small", null, fail.reason));
    box.title = `Failing since ${timeLabel(fail.since)}`;
    body.push(box);
  }
  // The big number: what the next run could free when the service knows, else what the last run freed.
  const last = rulesData.last_runs?.[rule.id];
  const could = rule.estimate_bytes;
  const shown = could ? could : last?.freed;
  if (shown) {
    const [n, unit] = bytes(shown).split(" ");
    const big = el("div", "rp-big", n);
    big.append(el("small", null, unit));
    const sub = el("div", "rp-sub", could ? `could free on the next run · from a preview ${ago(rule.estimate_at)}` : `freed by the last run · ${ago(last.ts)}`);
    body.push(big, sub);
  }
  const ran = !busy && lastRuns.get(rule.id);
  if (ran && !(fail && ran.kind === "failed")) body.push(el("div", `rp-note ${ran.kind}`, `Ran ${ago(ran.ts)} · ${ran.text}`));
  // New rule is the view's one filled button; these stay outlined.
  const acts = el("div", "rp-acts");
  if (rule.enabled) {
    const run = button(busy ? "Running…" : "Run once", "ghost", () => runRule(rule));
    run.prepend(ruleIcon("play"));
    run.disabled = busy;
    run.title = runTitle(rule);
    const look = button("Preview", "ghost", () => previewRule(rule.id));
    look.prepend(ruleIcon("eye"));
    acts.append(run, look, button("Pause", "rp-quiet", () => pauseRule(rule)));
  } else acts.append(button("Turn on", "ghost", () => previewRule(rule.id)), button("Edit", "rp-quiet", () => editRule(rule)));
  const more = moreButton(rule);
  more.classList.add("rp-more");
  acts.append(more);
  body.push(acts);
  const runs = ruleRuns(rule, fail);
  if (runs.length > 1) body.push(el("h4", null, `Last ${counted(runs.length, "run")}`), runBars(runs, "rp-bars", 56));
  body.push(ruleProps(rule));
  host.replaceChildren(...body);
  host.setAttribute("aria-label", rule.name);
}
// What a rule does, in plain words; the command or folder stays in the row's tooltip and panel.
const RULE_WHAT = {
  brew_cleanup: "Deletes downloads older than {d} d and old versions",
  docker_build_cache: "Deletes build cache unused for {d} d",
  docker_unused: "Deletes stopped containers and images over {d} d old",
  npm_cache: "Checks the cache, drops what it no longer needs",
  uv_cache: "Deletes entries nothing uses",
  pnpm_store: "Deletes packages no project uses",
  unavailable_simulators: "Deletes simulators that can no longer boot",
  stale_node_modules: "Deletes node_modules of projects idle {d} d",
  build_outputs: "Deletes build outputs of projects idle {d} d",
  build_outputs_review: "Deletes build folders and envs of projects idle {d} d",
  xcode_derived_data: "Deletes project data untouched for {d} d",
  xcode_device_support: "Deletes device symbols older than {d} d",
  gradle_wrapper: "Deletes Gradle versions unused for {d} d",
  playwright_browsers: "Deletes unused browser builds after {d} d",
  puppeteer_browsers: "Deletes browser builds older than {d} d",
};
function ruleWhat(rule, scope) {
  const text = RULE_WHAT[rule.scope];
  if (text) return text.replace("{d}", rule.days);
  const kind = ruleKindOf(rule, scope);
  if (kind === "folders") return `Deletes folders unused for ${rule.days} d`;
  if (kind === "command") return scope?.name || "";
  return `Deletes files older than ${rule.days} d`;
}
// The last seven days, today included, and what each rule's runs freed on each.
function weekFreed() {
  const days = [];
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  for (let i = 6; i >= 0; i--) days.push({ start: today.getTime() / 1000 - i * 86400, parts: new Map(), total: 0 });
  const byRule = new Map();
  let total = 0;
  for (const run of rulesData.freed || []) {
    const day = [...days].reverse().find((d) => run.ts >= d.start);
    if (!day) continue;
    day.parts.set(run.rule_id, (day.parts.get(run.rule_id) || 0) + run.bytes);
    day.total += run.bytes;
    byRule.set(run.rule_id, (byRule.get(run.rule_id) || 0) + run.bytes);
    total += run.bytes;
  }
  return { days, byRule, total };
}
const RULE_HUES = ["oklch(58% .11 152)", "oklch(62% .1 200)", "oklch(66% .11 70)", "oklch(62% .13 20)", "oklch(60% .1 260)", "oklch(64% .1 320)"];
// One colour per rule that freed space this week, largest first; the week chart and its row share it.
function ruleHues(week) {
  const hues = new Map();
  [...week.byRule.entries()].sort((a, b) => b[1] - a[1]).forEach(([id], i) => hues.set(id, RULE_HUES[i] || "var(--t3)"));
  return hues;
}
function rulesHero(week, hues, off) {
  const host = $("rules-hero");
  const lead = el("div", "br-lead");
  const big = el("div", "br-big");
  const [n, unit] = bytes(week.total).split(" ");
  big.append(el("span", null, n), el("small", null, unit));
  lead.append(el("span", "br-k", "Freed in 7 days"), big);
  const chart = el("div", "rh-week");
  chart.setAttribute("role", "img");
  const top = Math.max(1, ...week.days.map((d) => d.total));
  const names = new Map(rulesData.rules.map((r) => [r.id, r.name]));
  week.days.forEach((d, i) => {
    const col = el("span", `rh-day${i === 6 ? " today" : ""}`);
    const stack = el("span", "rh-stack");
    stack.style.height = `${d.total ? Math.max(3, (d.total / top) * 44) : 3}px`;
    for (const [id, v] of d.parts) {
      const part = el("i");
      part.style.cssText = `height:${(v / d.total) * 100}%;background:${hues.get(id)}`;
      stack.append(part);
    }
    if (!d.total) stack.classList.add("none");
    const date = new Date(d.start * 1000);
    col.title = d.total ? [...d.parts].map(([id, v]) => `${names.get(id) || id} ${bytes(v)}`).join("\n") : "Nothing freed";
    col.append(stack, el("small", null, i === 6 ? "Today" : date.toLocaleDateString("en-US", { weekday: "short" })));
    chart.append(col);
  });
  chart.setAttribute("aria-label", week.days.map((d) => bytes(d.total)).join(", "));
  const parts = [lead, chart];
  const more = couldSum(off);
  if (more) {
    const kv = el("div", "br-kv");
    kv.append(el("b", null, couldText(more)), el("span", null, "more if turned on"));
    kv.title = "What the next run of each rule that is off would free, where a preview can tell";
    parts.push(kv);
  }
  host.replaceChildren(...parts);
}
// Next run on the coming 24 hours: a dot at its time, hollow at the end when it is later.
function nextStrip(rules) {
  const host = el("span", "rnext");
  const now = Date.now() / 1000;
  for (const r of rules) {
    if (!r.next_run || r.frequency === "manual") continue;
    const t = r.next_run - now;
    const dot = el("i", t > 86400 ? "later" : r.waiting ? "wait" : "");
    dot.style.left = `${Math.min(100, Math.max(0, (t / 86400) * 100))}%`;
    dot.title = `${r.name} · ${r.waiting ? `waiting: ${r.waiting}` : nextText(r)} · ${scheduleText(r)}`;
    host.append(dot);
  }
  return host;
}
function ruleAmount(rule, scope, most) {
  const cell = el("span", "ramount");
  const bar = el("span", "rbar");
  const fill = el("i");
  bar.append(fill);
  if (rule.enabled) {
    const v = most.week.get(rule.id) || 0;
    fill.style.width = `${(v / most.top) * 100}%`;
    fill.style.background = most.hues.get(rule.id) || "var(--t3)";
    cell.append(bar, el("b", v ? "" : "none", bytes(v)));
    cell.title = `Freed in the last 7 days · ${bytes(v)}`;
  } else if (rule.estimate_bytes === null || rule.estimate_bytes === undefined) {
    cell.append(el("span", "rq", ruleKindOf(rule, scope) === "command" ? "Known after a run" : "Not worked out yet"));
    cell.title = `Could free · ${couldNote(rule, scope)}`;
  } else {
    fill.className = "est";
    fill.style.width = `${(rule.estimate_bytes / most.could) * 100}%`;
    cell.append(bar, el("b", rule.estimate_bytes ? "" : "none", couldText(rule.estimate_bytes)));
    cell.title = `Could free · ${couldNote(rule, scope)}`;
  }
  return cell;
}
function ruleLast(rule) {
  const cell = el("span", "rlast");
  if (!rule.last_run) return cell.append(el("span", "none", rule.enabled ? "Never" : "")), cell;
  const today = new Date().toDateString() === new Date(rule.last_run * 1000).toDateString();
  cell.append(el("span", null, today ? timeLabel(rule.last_run, false) : new Date(rule.last_run * 1000).toLocaleDateString("en-US", { month: "short", day: "numeric" })));
  cell.title = `Last run ${timeLabel(rule.last_run)}`;
  const skipped = rulesData.last_runs?.[rule.id]?.skipped;
  if (skipped) {
    const note = el("span", "chip rskip", "Skipped");
    note.title = `Skipped: ${skipped}`;
    cell.append(note);
  }
  return cell;
}
function ruleCols(cols) {
  const head = el("div", "rcols");
  head.append(el("span"), el("span"), ...cols.map((c) => el("span", null, c)));
  return head;
}
// A group's quiet rules folded into one row: their names, and their next runs on one strip.
function foldRow(key, text, list, open, next) {
  const row = el("button", "rrow rfold");
  row.type = "button";
  row.setAttribute("aria-expanded", String(open));
  const name = el("span", "rrow-name");
  name.append(el("b", null, text));
  const chips = el("span", "rfold-chips");
  for (const r of list) chips.append(el("span", "chip flat", r.name));
  row.append(el("span", "rfold-mark", open ? "−" : "+"), name, chips, next ? nextStrip(list) : el("span"));
  row.onclick = () => {
    ruleView[key] = !open;
    drawRules();
  };
  return row;
}
// Draws the list and the panel from rulesData; rules() fetches it. Failing rules first; then the
// scheduled ones that freed space this week, largest first, with those that freed nothing folded;
// then the ones that are off, by what they could free, those that could free nothing folded.
function drawRules() {
  if (!rulesData) return;
  closeRuleMenu();
  const all = rulesData.rules;
  if (ruleView.selected === undefined) ruleView.selected = all.find((r) => ruleState(r).fail)?.id ?? undefined;
  const chosen = all.find((r) => r.id === ruleView.selected);
  if (ruleView.selected && !chosen) ruleView.selected = null;
  const week = weekFreed();
  const hues = ruleHues(week);
  const fail = all.filter((r) => ruleState(r).fail);
  const on = all.filter((r) => r.enabled && !ruleState(r).fail);
  const off = all.filter((r) => !r.enabled);
  rulesHero(week, hues, off);
  const freed = (r) => week.byRule.get(r.id) || 0;
  const busy = on.filter((r) => freed(r)).sort((a, b) => freed(b) - freed(a));
  const quiet = on.filter((r) => !freed(r));
  const est = (r) => r.estimate_bytes;
  const known = off.filter((r) => est(r)).sort((a, b) => est(b) - est(a));
  const unknown = off.filter((r) => est(r) === null || est(r) === undefined);
  const none = off.filter((r) => est(r) === 0);
  const most = {
    week: week.byRule,
    hues,
    top: Math.max(1, ...week.byRule.values()),
    could: Math.max(1, ...off.map((r) => est(r) || 0)),
  };
  // A linked or chosen rule inside a fold opens it.
  const inside = (list) => list.some((r) => r.id === ruleView.selected);
  const parts = [];
  const group = (kind, title, n) => {
    const head = el("div", "rgroup");
    const count = el("span", "rgroup-n", n);
    count.title = counted(n, "rule");
    head.append(ruleStatus(kind), el("span", "rgroup-name", title), count);
    parts.push(head);
  };
  const row = (r) => ruleRow(r, most);
  if (fail.length) {
    group("fail", "Failing", fail.length);
    parts.push(ruleCols(["7 days", "Last run", "Next · 24 h"]), ...fail.map(row));
  }
  if (on.length) {
    group("on", "Scheduled", on.length);
    parts.push(ruleCols(["7 days", "Last run", "Next · 24 h"]), ...busy.map(row));
    if (quiet.length) {
      const open = !!ruleView.quietOpen || inside(quiet);
      parts.push(foldRow("quietOpen", `${counted(quiet.length, "rule")} · nothing to clean this week`, quiet, open, true));
      if (open) parts.push(...quiet.map(row));
    }
  }
  if (off.length) {
    group("off", "Off", off.length);
    parts.push(ruleCols(["Could free", "Last run", ""]), ...known.map(row), ...unknown.map(row));
    if (none.length) {
      const open = !!ruleView.noneOpen || inside(none);
      parts.push(foldRow("noneOpen", `${counted(none.length, "rule")} · nothing to clean now`, none, open, false));
      if (open) parts.push(...none.map(row));
    }
  }
  $("rule-list").replaceChildren(...(parts.length ? parts : [empty("No rules yet")]));
  rulePanel(chosen || null);
}
async function rules() {
  await knowPlatform();
  rulesData = await api("/api/rules");
  failingBadge(rulesData.failing);
  // Agent permission, shown in the rule panel; optional.
  api("/api/agent")
    .then((a) => {
      if (ruleView.agents !== !!a.removal) {
        ruleView.agents = !!a.removal;
        if (state.view === "rules") drawRules();
      }
    })
    .catch(() => {});
  // A run asked for in another tab, or before this page was reloaded.
  for (const id of rulesData.queued || [])
    if (!runningRules.has(id)) {
      const rule = rulesData.rules.find((r) => r.id === id);
      if (rule) watchRun(rule, rulesData.last_runs?.[id]?.ts || 0).catch(() => runningRules.delete(id));
    }
  // A link to a rule (#rules=<scope>) opens it, once per link.
  if (state.anchor !== ruleView.anchor) {
    ruleView.anchor = state.anchor;
    const linked = state.anchor && rulesData.rules.find((r) => r.scope === state.anchor);
    if (linked) {
      ruleView.selected = linked.id;
      ruleView.filter = "all";
    }
  }
  drawRules();
  const results = { removed: "Removed", trashed: "Moved to Trash", checked: "Checked", skipped: "Skipped", pending: "Running", deleting: "Deleting", unknown: "Unverified", held: "Held", ran: "Ran", failed: "Failed", enabled: "Enabled", paused: "Paused", labelled: "Labelled", unlabelled: "Label removed" };
  const unsized = new Set(["labelled", "unlabelled"]);
  const actors = { manual: "Manual", agent: "Agent" };
  const who = (item) => item.rule_name || actors[item.rule_id] || (item.rule_id ? "Deleted rule" : "Manual");
  const outcome = (item) => (unsized.has(item.status) ? results[item.status] : `${results[item.status]} · ${bytes(item.bytes)}`);
  const line = (item, tag = "div") => {
    const row = el(tag, `audit-line ${item.status === "failed" ? "failed" : ""}`);
    row.append(el("time", null, timeLabel(item.ts, false)), el("span", null, `${who(item)} · ${item.path}${item.reason ? " · " + item.reason : ""}`), el("span", "result", outcome(item)));
    return row;
  };
  // One run writes one row per folder or tool, all with the run's timestamp: they fold into one line.
  const runs = [];
  for (const item of rulesData.history) {
    const last = runs.at(-1);
    if (last && item.rule_id && last[0].rule_id === item.rule_id && last[0].ts === item.ts && !unsized.has(item.status)) last.push(item);
    else runs.push([item]);
  }
  const days = [];
  for (const run of runs) {
    const key = new Date(run[0].ts * 1000).toDateString();
    if (days.at(-1)?.key !== key) days.push({ key, ts: run[0].ts, runs: [] });
    days.at(-1).runs.push(run);
  }
  const today = new Date().toDateString();
  $("audit").replaceChildren(
    ...(runs.length
      ? days.flatMap((day) => [
          el("h3", "audit-day", day.key === today ? "Today" : new Date(day.ts * 1000).toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric" })),
          ...day.runs.map((run) => {
            if (run.length === 1) return line(run[0]);
            const fold = el("details", "audit-run"),
              head = el("summary", `audit-line ${run.some((r) => r.status === "failed") ? "failed" : ""}`);
            const tally = Object.entries(run.reduce((a, r) => ((a[r.status] = (a[r.status] || 0) + 1), a), {}))
              .map(([status, n]) => `${results[status]} ${n}`)
              .join(" · ");
            const freed = run.reduce((a, r) => a + (["removed", "trashed", "ran"].includes(r.status) ? r.bytes || 0 : 0), 0);
            head.append(el("time", null, timeLabel(run[0].ts, false)), el("span", null, `${who(run[0])} · ${counted(run.length, "item")} · ${tally}`), el("span", "result", freed ? bytes(freed) : "—"));
            fold.append(head, ...run.map((item) => line(item)));
            return fold;
          }),
        ])
      : [empty("No history yet")]),
  );
  $("audit").prepend(...cameBack(rulesData.came_back || []));
  dups().catch(() => {});
}
// ⌘K: run an enabled rule (the same path as its Run button) or preview an off one.
// The rules load once at start so the palette has them before Cleanup is opened.
function rulesSoon() {
  if (rulesData || rulesSoon.pending) return;
  rulesSoon.pending = api("/api/rules")
    .then((data) => (rulesData ||= data))
    .catch(() => {})
    .finally(() => (rulesSoon.pending = null));
}
(window.dlPalette ||= []).push(() => {
  if (!rulesData) {
    rulesSoon();
    return [];
  }
  return rulesData.rules.map((rule) =>
    rule.enabled
      ? { group: "Run", label: `Run ${rule.name}`, hint: rulesData.last_runs?.[rule.id]?.freed ? bytes(rulesData.last_runs[rule.id].freed) : "", run: () => work(null, () => runRule(rule)) }
      : { group: "Run", label: `Preview ${rule.name}`, run: () => work(null, () => previewRule(rule.id)) },
  );
});
rulesSoon();
/* ---------- duplicates ---------- */
// Copies of large files. Each bar is what the extra copies take: solid is
// what removing them frees, lighter is shared with clones (or held by a
// snapshot), striped is copies that stay: only loose files in your own
// folders are offered.
const dupView = { under: "~", open: new Set(), allCopies: new Set(), all: false, timer: null, data: null };
const DUP_KINDS = { cloned: "Cloned", partial: "Partly cloned", unknown: "Not measured" };
// The parts of a group's (or all groups') bar.
function dupParts(g) {
  const held = g.inside_bytes || 0;
  const frees = Math.max(0, g.frees || 0);
  const removable = g.allocated ?? Math.max(0, (g.duplicate_bytes || 0) - held);
  return { frees, shared: Math.max(0, removable - frees), held };
}
function dupBar(parts, width, cls) {
  const bar = el("span", cls ? `dup-bar ${cls}` : "dup-bar"),
    fill = el("i");
  fill.style.width = `${Math.max(1, width)}%`;
  const whole = parts.frees + parts.shared + parts.held || 1;
  const pct = (n) => `${(100 * n) / whole}%`;
  if (parts.shared > 0.01 * whole) {
    const kept = el("b", "kept");
    kept.style.left = pct(parts.frees);
    kept.style.right = pct(parts.held);
    fill.append(kept);
  }
  if (parts.held > 0) {
    const held = el("b", "held");
    held.style.left = pct(parts.frees + parts.shared);
    fill.append(held);
  }
  bar.append(fill);
  return bar;
}
// Why nothing is offered: what the kept copy is part of, else the first one held.
function dupKeptLabel(g) {
  const part = g.entries.find((e) => e.inside);
  return part ? part.inside.label : "Kept";
}
const DUP_ROWS = 12;
async function dups() {
  const data = await api(`/api/duplicates?under=${encodeURIComponent(dupView.under)}`);
  dupView.data = data;
  drawDups(data);
  clearTimeout(dupView.timer);
  if (data.running) dupView.timer = setTimeout(() => state.view === "rules" && dups().catch(() => {}), 1500);
}
for (const b of $("dups-scope").querySelectorAll("button"))
  b.onclick = () =>
    work(b, async () => {
      dupView.under = b.dataset.under;
      dupView.open.clear();
      dupView.allCopies.clear();
      dupView.all = false;
      pressed("dups-scope", "under", dupView.under);
      await dups();
    });
$("dups-find").onclick = () =>
  work(null, async () => {
    if (dupView.data?.running) return;
    await api("/api/duplicates/run", { under: dupView.under });
    await dups();
  });
function dupRing(fraction) {
  const r = 6,
    c = 2 * Math.PI * r;
  const ring = svg("svg", { viewBox: "0 0 16 16", class: "dup-ring", "aria-hidden": "true" });
  ring.append(svg("circle", { cx: 8, cy: 8, r, class: "track" }), svg("circle", { cx: 8, cy: 8, r, class: "done", "stroke-dasharray": `${c * fraction} ${c}`, transform: "rotate(-90 8 8)" }));
  return ring;
}
function copies(n) {
  return `${count(n)} ${n === 1 ? "copy" : "copies"}`;
}
// Where the copies are: the shared folder once, then what differs.
function dupWhere(entries) {
  const dirs = [...new Set(entries.map((e) => dirOf(e.path)))];
  if (dirs.length === 1) return dirs[0];
  const parts = dirs.map((d) => d.split("/"));
  let same = 0;
  while (parts.every((p) => p[same] !== undefined && p[same] === parts[0][same])) same++;
  // One copy in the shared folder itself: name that folder in each tail.
  if (same && parts.some((p) => p.length === same)) same--;
  const head = parts[0].slice(0, same);
  const lead = head.length > 3 ? ["…", ...head.slice(-2)] : head;
  const tails = parts.map((p) => p.slice(same).join("/"));
  const listed = tails.slice(0, 2).join(", ") + (tails.length > 2 ? `, +${tails.length - 2}` : "");
  return same ? `${lead.join("/")}/{${listed}}` : listed;
}
function dupRow(g, top) {
  const key = g.keeper.path;
  const open = dupView.open.has(key);
  const row = el("div", `dup-row${open ? " open" : ""}`);
  const head = el("button", "dup-head");
  head.type = "button";
  head.setAttribute("aria-expanded", String(open));
  const name = el("span", "dup-name");
  name.append(el("span", "name", g.name), el("span", "sub", dupWhere(g.entries)));
  name.title = g.entries.map((e) => e.path).join("\n");
  const parts = dupParts(g);
  const bar = dupBar(parts, (100 * (parts.frees + parts.shared + parts.held)) / top);
  const told = [`${bytes(g.duplicate_bytes)} in ${copies(g.copies - 1)}`, `frees ${bytes(g.frees)}`];
  if (parts.shared) told.push(`${bytes(parts.shared)} shared with clones${g.snapshots ? " or held by snapshots" : ""}`);
  if (parts.held) told.push(`${bytes(parts.held)} kept: not loose files in your folders`);
  bar.title = told.join(" · ");
  const frees = el("span", "dup-frees");
  if (g.frees === null) frees.append(el("span", "rq", "—"));
  else if (g.kind === "kept") frees.append(el("b", "none", "—"));
  else frees.append(el("b", g.frees < 2 ** 20 ? "none" : "", g.frees < 2 ** 20 ? "≈ 0" : bytes(g.frees)));
  const kind = el("span", "dup-kind");
  if (g.kind === "kept") {
    const part = el("span", "chip inside", dupKeptLabel(g));
    part.title = [...new Set(g.entries.filter((e) => e.inside).map((e) => e.inside.label))].join(" · ");
    kind.append(part);
  } else if (DUP_KINDS[g.kind]) kind.append(el("span", `chip ${g.kind}`, DUP_KINDS[g.kind]));
  head.append(el("span", "dup-n", `${g.copies}×`), name, bar, frees, kind, sure(g));
  head.onclick = () => {
    if (open) dupView.open.delete(key);
    else dupView.open.add(key);
    drawDups(dupView.data);
  };
  row.append(head);
  if (open) row.append(dupCopies(g));
  return row;
}
const SHARING = { full: ["Clone", "Shares every block with the other copies in its stream"], partial: ["Partly shared", "Shares some blocks, such as a clone edited later"] };
// What sets each copy apart: the path less the folders all copies share at
// its start and the parts they share at its end.
function dupApart(paths) {
  const parts = paths.map((p) => p.split("/"));
  const short = Math.min(...parts.map((p) => p.length));
  let head = 0,
    tail = 0;
  while (head < short - 1 && parts.every((p) => p[head] === parts[0][head])) head++;
  while (tail < short - head - 1 && parts.every((p) => p[p.length - 1 - tail] === parts[0][parts[0].length - 1 - tail])) tail++;
  return parts.map((p) => {
    const mid = p.slice(head, p.length - tail).join("/");
    return (head > 1 ? "…/" : p.slice(0, head).map((x) => x + "/").join("")) + mid + (tail ? "/…" : "");
  });
}
const DUP_COPIES = 12;
function dupCopies(g) {
  const box = el("div", "dup-copies");
  const apart = dupApart(g.entries.map((e) => e.path));
  const all = dupView.allCopies.has(g.keeper.path);
  // Copies on one data stream share a number, so pairs read at a glance.
  const onStream = {};
  for (const e of g.entries) onStream[e.stream] = (onStream[e.stream] || 0) + 1;
  const paired = Object.values(onStream).some((n) => n > 1) && Object.keys(onStream).length > 1;
  g.entries.forEach((e, i) => {
    if (i >= DUP_COPIES && !all) return;
    const line = el("div", `dup-copy${e.keeper ? " keep" : ""}`);
    const removable = e.removable ?? !e.keeper;
    const mark = e.keeper ? el("span", "chip keep", "Keep") : el("span", removable ? "dup-dot" : "dup-dot held");
    mark.title = e.keeper ? g.keeper.reason : removable ? "Can go" : "Stays: not a loose file in your folders";
    // Long paths lose their start, not the part that tells copies apart.
    const where = el("span", "dup-path");
    where.append(el("bdi", null, apart[i]));
    where.title = [e.path, ...e.links.map((l) => `Hard link: ${l}`)].join("\n");
    const facts = el("span", "dup-facts");
    if (e.inside) {
      const part = el("span", "chip flat inside", e.inside.label);
      part.title = `${e.inside.hint}\n${e.inside.root}`;
      facts.append(part);
    }
    const share = SHARING[e.sharing];
    if (share) {
      const chipEl = el("span", "chip flat", paired && onStream[e.stream] > 1 ? `${share[0]} ${e.stream}` : share[0]);
      chipEl.title = share[1] + (e.clones_elsewhere ? ` · ${copies(e.clones_elsewhere)} elsewhere` : "");
      facts.append(chipEl);
    }
    if (e.links.length) facts.append(el("span", "chip flat", `+${e.links.length} link${e.links.length > 1 ? "s" : ""}`));
    if (e.label) facts.append(el("span", "dup-label", e.label));
    facts.append(el("time", null, timeLabel(e.modified)));
    line.append(mark, where, facts);
    box.append(line);
  });
  if (g.entries.length > DUP_COPIES && !all) {
    const more = el("button", "ghost pill dup-all", `Show all ${count(g.entries.length)}`);
    more.type = "button";
    more.onclick = () => {
      dupView.allCopies.add(g.keeper.path);
      drawDups(dupView.data);
    };
    box.append(more);
  }
  const act = el("div", "dup-act");
  act.append(el("span", "hint", `Keep · ${g.keeper.reason}`), el("span", "grow-space"));
  // extras are the names one Trash preview takes (hard links included);
  // move counts the distinct copies among them, offered all that may go.
  const part = g.entries.find((e) => !e.keeper && e.inside) || g.entries.find((e) => e.inside);
  const move = g.move ?? g.extras.length,
    offered = g.offered ?? move;
  if (g.kind === "kept") act.append(el("span", "hint", part ? part.inside.hint : "None can go on its own"));
  else if (g.kind === "cloned") act.append(el("span", "hint", "Clones · frees ≈ 0"));
  else if (g.extras.length) {
    const label = move < offered ? `Move ${count(move)} of ${copies(offered)} to Trash` : `Move ${copies(move)} to Trash`;
    const go = el("button", "ghost pill risky", label);
    go.type = "button";
    go.title = move < offered ? "Frees counts these; the rest can go in a next move" : "The Trash preview shows what moving these frees";
    // Nothing moves if the copy kept is gone or changed by then.
    go.onclick = () => work(go, () => confirmTrash(g.extras, [g.keeper.path], g.expected));
    act.append(go);
  } else act.append(el("span", "hint", "None can go"));
  box.append(act);
  return box;
}
function drawDups(data) {
  const run = data.running,
    result = data.result,
    find = $("dups-find");
  if (run) {
    const p = run.progress || {};
    find.replaceChildren(dupRing(p.fraction || 0), el("span", null, `${Math.round((p.fraction || 0) * 100)}%`));
    find.title = `Reading ${run.under} · ${bytes(p.bytes_hashed || 0)}, at most ${bytes(p.budget_bytes)}`;
    find.classList.add("busy");
  } else {
    find.replaceChildren(el("span", null, result ? "Find again" : "Find"));
    find.title = `Reads large files at low priority, at most ${data.budget_gib} GiB per search`;
    find.classList.remove("busy");
  }
  const scoped = result && !["~", "/"].includes(result.under) ? `${result.under} · ` : "";
  $("dups-when").textContent = result ? scoped + ago(result.searched_at) : "";
  pressed("dups-scope", "under", dupView.under);
  const host = $("dups");
  if (!result) {
    host.replaceChildren(empty(run ? "Reading…" : "Not searched yet"));
    return;
  }
  const sum = result.summary,
    groups = result.groups;
  const hero = el("div", "dup-hero");
  const lead = el("div", "br-lead"),
    big = el("div", "br-big");
  const [n, unit] = bytes(sum.frees).split(" ");
  big.append(el("span", null, n), el("small", null, unit));
  lead.append(el("span", "br-k", "Frees"), big);
  const naive = el("div", "br-kv");
  naive.append(el("b", null, bytes(sum.duplicate_bytes)), el("span", null, `in ${count(sum.copies - sum.groups)} extra copies`));
  const total = el("div", "dup-total");
  const parts = { frees: Math.max(0, sum.frees), shared: Math.max(0, sum.allocated - sum.frees), held: sum.inside_bytes || 0 };
  const bar = dupBar(parts, 100, "wide");
  const legend = el("div", "dup-legend");
  legend.title = "Removing the extra copies frees the solid part. The lighter part stays on disk: clones and hard links share those blocks with the copy you keep, or a local snapshot holds them for now. Striped: copies kept. Only loose files in Desktop, Documents, Downloads, Movies, Music, Pictures or a folder you labelled Your own data are offered, outside hidden folders, packages, environments and repositories.";
  const k = sum.kinds;
  legend.append(el("span", "key frees", `Frees ${bytes(parts.frees)}`), el("span", "key kept", `Already shared ${bytes(parts.shared)}`));
  if (parts.held) legend.append(el("span", "key held", `Kept ${bytes(parts.held)}`));
  const tally = [`${count(k.duplicates)} real`, `${count(k.partial)} partly`, `${count(k.cloned)} cloned`];
  if (k.kept) tally.push(`${count(k.kept)} kept`);
  legend.append(el("span", "grow-space"), el("span", "hint", tally.join(" · ")));
  total.append(bar, legend);
  hero.append(lead, naive, total);
  const list = el("div", "dup-list");
  const shown = dupView.all ? groups : groups.slice(0, DUP_ROWS);
  const top = Math.max(1, ...groups.map((g) => {
    const p = dupParts(g);
    return p.frees + p.shared + p.held;
  }));
  list.append(...shown.map((g) => dupRow(g, top)));
  if (groups.length > shown.length) {
    const more = el("button", "ghost pill dup-more", `Show all ${count(groups.length)}`);
    more.type = "button";
    more.onclick = () => {
      dupView.all = true;
      drawDups(dupView.data);
    };
    list.append(more);
  }
  const c = result.coverage;
  const foot = el("div", "dup-foot hint");
  const said = [`${counted(c.files_hashed, "file")} read · ${bytes(c.bytes_hashed)}`];
  if (result.more) said.push(`${count(result.more)} smaller groups not shown`);
  if (c.cached) said.push(`${count(c.cached)} from cache`);
  if (c.clone_matched) said.push(`${count(c.clone_matched)} matched as clones`);
  if (c.skipped.protected) said.push(`${count(c.skipped.protected)} in protected folders not read`);
  if (c.skipped.changed) said.push(`${count(c.skipped.changed)} changed while read`);
  if (result.stale) said.push(`${count(result.stale)} changed since`);
  foot.append(el("span", null, said.join(" · ")));
  if (result.partial) foot.append(el("span", "chip partial", `Budget reached · ${count(c.skipped.budget)} files left`));
  foot.title = "Same size, then the first and last 64 KiB, then the whole file (BLAKE2b). Clones of one APFS data stream are read once.";
  host.replaceChildren(...(groups.length ? [hero, list, foot] : [empty("No duplicates of 16 MiB or more"), foot]));
}
function button(title, cls, handler) {
  const b = el("button", cls, title);
  b.type = "button";
  b.onclick = () => work(b, handler);
  return b;
}
function chosenScope() {
  return rulesData.scopes.find((s) => s.id === $("edit-form").elements.scope.value);
}
function updateScope() {
  const form = $("edit-form"),
    chosen = chosenScope();
  if (!chosen) return;
  const custom = !!chosen.custom,
    command = chosen.kind === "command",
    folders = chosen.kind === "folders";
  $("custom-fields").hidden = !custom;
  form.elements.root.required = form.elements.patterns.required = custom;
  $("cap-field").hidden = command;
  $("days-field").hidden = command && !chosen.uses_days;
  // A hidden field must not block submit (required, min, max); the rule ignores its value.
  form.elements.cap_mib.disabled = $("cap-field").hidden;
  form.elements.days.disabled = $("days-field").hidden;
  // Folders rules remove whole folders, so they allow a larger cap per run.
  const cap = form.elements.cap_mib;
  cap.max = chosen.cap_max || 2048;
  if (!editing && folders && Number(cap.value) === 100) cap.value = 10240;
  if (!editing && !folders && Number(cap.value) > Number(cap.max)) cap.value = 100;
  const hours = form.elements.every_hours;
  if (hours.dataset.auto !== "false") hours.value = defaultHours(chosen);
  hoursUnit();
  $("days-field").firstChild.nodeValue = command ? "Days unused" : folders ? "Days untouched" : "Days to keep";
  $("scope-note").textContent = custom ? chosen.note : command ? `${chosen.command} · ${chosen.note}` : folders ? `${chosen.where} · ${chosen.note}` : `${chosen.where} · ${chosen.patterns.join(", ")}`;
}
// "Every 1 hour", "Every 6 hours".
function hoursUnit() {
  $("hours-unit").textContent = Number($("edit-form").elements.every_hours.value) === 1 ? "hour" : "hours";
}
// Scope: a pill that opens a list of the scopes grouped by kind, in the style of the rest of the
// page. Keyboard: ↓ ↑ Enter Space open it; in it ↓ ↑ Home End move, a letter jumps, Enter or
// Space chooses, Esc and Tab close it.
const SCOPE_KINDS = [
  ["files", "Old files"],
  ["command", "The tool's own cleanup"],
  ["folders", "Whole folders"],
];
function scopeHint(scope) {
  if (scope.custom) return "A folder you choose";
  if (scope.kind === "command") return scope.command;
  return scope.where;
}
function buildScopeMenu() {
  const menu = $("scope-menu");
  const groups = SCOPE_KINDS.map(([kind, title]) => {
    const list = rulesData.scopes.filter((s) => !s.custom && s.kind === kind);
    if (!list.length) return null;
    const group = el("div", "scope-group");
    group.setAttribute("role", "group");
    const head = el("div", "scope-group-head", title);
    head.id = `scope-group-${kind}`;
    group.setAttribute("aria-labelledby", head.id);
    group.append(head, ...list.map(scopeOption));
    return group;
  }).filter(Boolean);
  const custom = rulesData.scopes.find((s) => s.custom);
  if (custom) groups.push(scopeOption(custom));
  menu.replaceChildren(...groups);
}
function scopeOption(scope) {
  const opt = el("div", "scope-opt");
  opt.id = `scope-opt-${scope.id}`;
  opt.dataset.scope = scope.id;
  opt.tabIndex = -1;
  opt.setAttribute("role", "option");
  opt.setAttribute("aria-selected", "false");
  opt.append(el("span", "scope-opt-name", scope.name), el("small", null, scopeHint(scope)));
  opt.onclick = () => {
    setScope(scope.id);
    closeScopeMenu(true);
  };
  return opt;
}
function scopeOptions() {
  return [...$("scope-menu").querySelectorAll(".scope-opt")];
}
function setScope(id) {
  const form = $("edit-form");
  const scope = rulesData.scopes.find((s) => s.id === id);
  if (!scope) return;
  form.elements.scope.value = id;
  $("scope-name").textContent = scope.name;
  for (const opt of scopeOptions()) opt.setAttribute("aria-selected", String(opt.dataset.scope === id));
  // The name follows the scope until the person types one.
  const name = form.elements.name;
  if (!name.value.trim() || name.dataset.auto === "true") {
    name.value = scope.custom ? "" : scope.name;
    name.dataset.auto = "true";
  }
  updateScope();
}
function openScopeMenu() {
  const menu = $("scope-menu"),
    pick = $("scope-pick");
  if (menu.matches(":popover-open")) return;
  const at = pick.getBoundingClientRect();
  menu.style.left = `${at.left}px`;
  menu.style.width = `${at.width}px`;
  menu.showPopover();
  const room = innerHeight - at.bottom - 12;
  const below = room >= Math.min(menu.scrollHeight, 220);
  menu.style.maxHeight = `${Math.max(160, Math.min(360, below ? room : at.top - 12))}px`;
  menu.style.top = below ? `${at.bottom + 4}px` : `${Math.max(8, at.top - 4 - menu.offsetHeight)}px`;
  pick.setAttribute("aria-expanded", "true");
  const chosen = scopeOptions().find((o) => o.getAttribute("aria-selected") === "true") || scopeOptions()[0];
  chosen?.focus({ preventScroll: true });
  chosen?.scrollIntoView({ block: "nearest" });
}
function closeScopeMenu(focus) {
  const menu = $("scope-menu");
  if (!menu.matches(":popover-open")) return;
  menu.hidePopover();
  $("scope-pick").setAttribute("aria-expanded", "false");
  if (focus) $("scope-pick").focus();
}
$("scope-pick").onclick = () => ($("scope-menu").matches(":popover-open") ? closeScopeMenu(true) : openScopeMenu());
$("scope-pick").onkeydown = (e) => {
  if (["ArrowDown", "ArrowUp"].includes(e.key)) {
    e.preventDefault();
    openScopeMenu();
  }
};
$("scope-menu").onkeydown = (e) => {
  const opts = scopeOptions();
  const i = opts.indexOf(document.activeElement);
  const move = (j) => {
    e.preventDefault();
    opts[(j + opts.length) % opts.length]?.focus();
  };
  if (e.key === "ArrowDown") move(i + 1);
  else if (e.key === "ArrowUp") move(i - 1);
  else if (e.key === "Home") move(0);
  else if (e.key === "End") move(opts.length - 1);
  else if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    if (opts[i]) setScope(opts[i].dataset.scope);
    closeScopeMenu(true);
  } else if (e.key === "Escape") {
    e.preventDefault();
    e.stopPropagation();
    closeScopeMenu(true);
  } else if (e.key === "Tab") closeScopeMenu();
  else if (e.key.length === 1 && /\S/.test(e.key)) {
    const k = e.key.toLowerCase();
    const order = [...opts.slice(i + 1), ...opts.slice(0, i + 1)];
    const hit = order.find((o) => o.textContent.trim().toLowerCase().startsWith(k));
    if (hit) move(opts.indexOf(hit));
  }
};
document.addEventListener("pointerdown", (e) => {
  if (!e.target.closest?.("#scope-menu, #scope-pick")) closeScopeMenu();
});
$("edit").addEventListener("close", () => closeScopeMenu());
$("edit-form").elements.name.addEventListener("input", (e) => (e.target.dataset.auto = String(!e.target.value.trim())));
// Every N hours starts at the kind's interval: files rules hourly, the others daily.
function defaultHours(scope) {
  return !scope || scope.custom || scope.kind === "files" ? 1 : 24;
}
// Schedule: one of Every | Daily | Weekly | Manual, with the fields it uses.
function setFrequency(freq) {
  $("edit-form").dataset.freq = freq;
  for (const b of $("freq").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset.freq === freq));
  const shown = { "hours-field": freq === "every", "weekday-field": freq === "weekly", "time-field": freq === "daily" || freq === "weekly", "manual-note": freq === "manual" };
  for (const [id, on] of Object.entries(shown)) {
    $(id).hidden = !on;
    for (const field of $(id).querySelectorAll("input, select")) field.disabled = !on;
  }
}
for (const b of $("freq").querySelectorAll("button")) b.onclick = () => setFrequency(b.dataset.freq);
// Only when: a condition's number counts only while its toggle is on.
const CONDITION_FIELDS = [
  ["cond-below", "below_gib"],
  ["cond-idle", "idle_min"],
  ["cond-above", "above_gib"],
];
function syncConditions() {
  const form = $("edit-form");
  for (const [box, name] of CONDITION_FIELDS) {
    form.elements[name].disabled = !$(box).checked;
    $(box).closest(".cond").classList.toggle("on", $(box).checked);
  }
  $("cond-ac").closest(".cond").classList.toggle("on", $("cond-ac").checked);
}
for (const id of ["cond-below", "cond-ac", "cond-idle", "cond-above"]) $(id).addEventListener("change", syncConditions);
$("edit-form").elements.every_hours.addEventListener("input", (e) => {
  e.target.dataset.auto = "false";
  hoursUnit();
});
function editRule(rule) {
  editing = rule;
  const form = $("edit-form");
  form.reset();
  buildScopeMenu();
  form.elements.name.dataset.auto = String(!rule);
  if (rule) for (const key of ["name", "days", "cap_mib"]) form.elements[key].value = rule[key];
  form.elements.scope.value = rule ? rule.scope : rulesData.scopes[0].id;
  if (rule && rule.scope === "custom") {
    form.elements.root.value = "~/" + rule.root;
    form.elements.patterns.value = JSON.parse(rule.patterns).join(", ");
  }
  const hours = form.elements.every_hours;
  const kept = rule?.frequency === "every" ? rule.every_hours : null;
  hours.dataset.auto = String(!kept || kept === defaultHours(ruleScope(rule)));
  hours.value = kept || defaultHours(chosenScope());
  if (rule?.at_time) form.elements.at_time.value = rule.at_time;
  if (rule?.weekday !== null && rule?.weekday !== undefined) form.elements.weekday.value = rule.weekday;
  // A new rule runs daily at 03:00; an existing one keeps its schedule.
  setFrequency(rule?.frequency || "daily");
  // Idle time is read on macOS only.
  $("idle-cond").hidden = state.platform === "linux";
  for (const [box, name] of CONDITION_FIELDS) {
    $(box).checked = !!rule?.[name] && !$(box).closest(".cond").hidden;
    if (rule?.[name]) form.elements[name].value = rule[name];
  }
  $("cond-ac").checked = !!rule?.on_ac;
  syncConditions();
  $("form-title").textContent = rule ? "Edit rule" : "New rule";
  setScope(form.elements.scope.value);
  $("edit").showModal();
}
$("edit-form").onsubmit = (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  work(form.querySelector(".primary"), async () => {
    const data = Object.fromEntries(new FormData(form));
    for (const key of ["every_hours", "at_time", "weekday", "below_gib", "idle_min", "above_gib"]) delete data[key];
    for (const [key, fallback] of [["days", 30], ["cap_mib", 100]]) {
      const kept = editing ? editing[key] : fallback;
      data[key] = data[key] === undefined || data[key] === "" ? kept : Number(data[key]);
    }
    // The schedule sends only the fields its frequency uses; a condition that is off is 0.
    const fields = form.elements,
      freq = form.dataset.freq || "every";
    data.frequency = freq;
    if (freq === "every") data.every_hours = Number(fields.every_hours.value);
    if (freq === "daily" || freq === "weekly") data.at_time = fields.at_time.value;
    if (freq === "weekly") data.weekday = Number(fields.weekday.value);
    data.on_ac = $("cond-ac").checked;
    for (const [box, name] of CONDITION_FIELDS) data[name] = $(box).checked && !$(box).closest(".cond").hidden ? Number(fields[name].value) : 0;
    if (!chosenScope().custom) {
      delete data.root;
      delete data.patterns;
    }
    if (editing) Object.assign(data, { rule_id: editing.id, version: editing.version });
    await api("/api/rule/save", data);
    $("edit").close();
    await rules();
  });
};
async function previewRule(id) {
  reviewing = await api("/api/rule/preview", { rule_id: id });
  const p = reviewing,
    r = p.rule;
  const area = $("preview-body");
  const command = p.kind === "command";
  const folders = p.kind === "folders";
  const headline = command ? (p.bytes ? `${bytes(p.bytes)} in target folders` : "Folder size not recorded") : folders ? `${bytes(p.bytes)} · ${counted(p.folders.length, "folder")}` : `${bytes(p.bytes)} · ${counted(p.files.length, "file")}`;
  area.replaceChildren(el("h3", null, r.name), el("div", "hint", p.root), el("div", "preview-number", headline));
  const meta = el("div", "rule-meta");
  const scope = rulesData.scopes.find((s) => s.id === r.scope);
  if (folders) meta.append(el("span", "tag", `Untouched ${counted(r.days, "day")}`), el("span", "tag", `Max ${bytes(r.cap_mib * 2 ** 20)} · ${p.max_folders} folders`));
  else if (!command) meta.append(el("span", "tag", `Keep ${counted(r.days, "day")}`));
  else if (scope && scope.uses_days) meta.append(el("span", "tag", `Unused ${counted(r.days, "day")}`));
  if (!command && !folders) meta.append(el("span", "tag", `Max ${r.cap_mib} MiB`));
  meta.append(el("span", "tag", scheduleText(r)), ...ruleConditions(r).map((c) => el("span", "tag", c)));
  area.append(meta);
  const list = el("div", "preview-files");
  if (folders && p.projects) {
    if (p.projects.length) area.append(outputsPreview(p));
    else list.append(el("div", null, p.scope_exists ? `No build outputs untouched for ${counted(r.days, "day")} right now` : "No recorded build outputs yet"));
    for (const s of p.skipped) {
      const line = el("div");
      line.append(el("span", null, `Keep ${s.path}`), el("span", null, s.reason));
      list.append(line);
    }
  } else if (folders) {
    for (const f of p.folders) {
      const line = el("div");
      line.append(el("span", null, f.path), el("span", null, `${bytes(f.bytes)} · ${f.reason}, since ${timeLabel(f.touched)}`));
      list.append(line);
    }
    for (const s of p.skipped) {
      const line = el("div");
      line.append(el("span", null, `Keep ${s.path}`), el("span", null, s.reason));
      list.append(line);
    }
    if (!p.folders.length) list.append(el("div", null, p.scope_exists ? `No folders untouched for ${counted(r.days, "day")} right now` : "Folder does not exist yet"));
  } else if (command) {
    for (const cmd of p.commands) {
      const line = el("div");
      line.append(el("span", null, cmd));
      list.append(line);
    }
    for (const s of p.skipped) {
      const line = el("div");
      line.append(el("span", null, `Skip ${s.item}`), el("span", null, s.reason));
      list.append(line);
    }
    if (!p.program) list.append(el("div", null, "Tool not installed"));
    else if (!p.commands.length && !p.skipped.length) list.append(el("div", null, "Nothing to clean right now"));
  } else {
    const many = (p.roots || []).length > 1;
    for (const file of p.files) {
      const line = el("div");
      line.append(el("span", null, many ? `${file.root.split("/").pop()}/${file.path}` : file.path), el("span", null, bytes(file.bytes)));
      list.append(line);
    }
    if (!p.files.length) list.append(el("div", null, p.scope_exists ? "No matching files right now" : "Folder does not exist yet"));
  }
  list.hidden = !list.childElementCount;
  area.append(list);
  if (p.repository) area.append(el("p", "hint", "Folder is inside a git repository, so the rule will not run"));
  if (p.limited || p.unreadable) area.append(el("p", "hint", `Scan or size limit reached · ${counted(p.unreadable, "item")} unreadable`));
  if (folders && p.recent) area.append(el("p", "hint", `${counted(p.recent, "folder")} touched in the last ${counted(r.days, "day")}, kept`));
  if (folders && !p.open_files_checked) area.append(el("p", "hint", "Cannot check open files right now; runs remove nothing until this works"));
  if (!p.pressure_ok) area.append(el("p", "hint", "Free space is above the trigger"));
  if (p.note) area.append(el("p", "hint", p.note));
  const when = schedulePhrase(r);
  area.append(el("p", "danger-note", command ? `Once enabled, these commands run ${when}. The tool decides what to delete.` : folders ? `Once enabled, it runs ${when}; each run permanently deletes up to ${p.max_folders} folders that are untouched at that time.` : `Once enabled, it runs ${when}; each run permanently deletes the files that match at that time.`));
  $("enable").hidden = !!r.enabled || (command && !p.program);
  $("preview").showModal();
}
// Build outputs: one bar of both tiers, then each project with its outputs (tier,
// size bar, days since anything in the project changed). Outputs of the other
// tier are dimmed: the other build-outputs rule removes them, this one only lists them.
const TIER_NAMES = { safe: "Safe", review: "Review" };
function outputsPreview(p) {
  const box = el("div", "bo");
  const total = Object.values(p.tiers).reduce((n, t) => n + t.bytes, 0);
  const bar = el("div", "bo-bar");
  const legend = el("div", "bo-legend");
  for (const [tier, t] of Object.entries(p.tiers)) {
    const off = t.included ? "" : " off";
    const part = el("i", tier + off);
    part.style.flexGrow = total ? t.bytes / total : 0;
    if (t.bytes) bar.append(part);
    const key = el("span", `bo-key${off}`);
    key.append(el("b", tier), el("span", null, TIER_NAMES[tier]), el("strong", null, bytes(t.bytes)), el("span", null, `· ${count(t.folders)}`));
    key.title = t.included ? "This rule removes these" : "Listed only; the other build-outputs rule removes these";
    legend.append(key);
  }
  if (total) box.append(bar);
  box.append(legend);
  const list = el("div", "bo-list");
  const largest = Math.max(1, ...p.projects.flatMap((g) => g.folders.map((f) => f.bytes)));
  const now = Date.now() / 1000;
  for (const g of p.projects) {
    const head = el("div", "bo-proj");
    const age = el("span", "bo-age", `${Math.floor((now - g.touched) / 86400)} d`);
    age.title = `Last change in the project ${timeLabel(g.touched)}`;
    head.append(el("span", "bo-path", g.path), ...g.types.map((t) => el("span", "tag", t)), age);
    head.firstChild.title = g.path;
    list.append(head);
    for (const f of g.folders) {
      const row = el("div", `bo-row${f.included ? "" : " off"}`);
      const meter = el("span", "bo-meter");
      const fill = el("i", f.tier);
      fill.style.width = `${Math.max(2, (100 * f.bytes) / largest)}%`;
      meter.append(fill);
      row.append(el("span", "bo-name", f.name), el("span", `bo-tier ${f.tier}`, TIER_NAMES[f.tier]), meter, el("span", "bo-size", bytes(f.bytes)));
      row.title = `${f.path} · ${f.included ? "removed by this rule" : "listed only"}`;
      list.append(row);
    }
  }
  box.append(list);
  return box;
}
$("enable").onclick = () =>
  work($("enable"), async () => {
    const p = reviewing;
    await api("/api/rule/enable", { rule_id: p.rule.id, version: p.rule.version, review_token: p.review_token });
    $("preview").close();
    await rules();
    notice("Rule enabled");
  });

/* ---------- full disk access ---------- */
async function fdaDialog() {
  const data = await api("/api/status");
  const scan = data.scan;
  $("fda-path").textContent = scan.probe;
  const on = scan.fda === "on";
  const regrant = !on && scan.fda_regrant;
  $("fda-state").textContent = on ? "On" : regrant ? "Grant again" : scan.fda === "off" ? "Off" : "Checking";
  $("fda-state").className = `chip ${on ? "shrink" : "flat"}`;
  $("fda-steps").hidden = on;
  $("fda-regrant").hidden = !regrant;
  $("fda").showModal();
}
$("fda-copy").onclick = () =>
  work($("fda-copy"), async () => {
    await navigator.clipboard.writeText($("fda-path").textContent);
    notice("Path copied");
  });
$("fda-open").onclick = () =>
  work($("fda-open"), async () => {
    await api("/api/fda/open", {});
    notice("Opened System Settings and Finder on the Mac");
  });
$("fda-check").onclick = () =>
  work($("fda-check"), async () => {
    await api("/api/fda/check", {});
    await new Promise((resolve) => setTimeout(resolve, 2500));
    await fdaDialog();
  });

/* ---------- forecast, digest & alerts ---------- */
const ALERT_KINDS = { low_space: "Low space", forecast: "Forecast", growth: "Folder growth", digest: "Weekly digest" };
function weekly(data) {
  // What cleanup rules freed in the week of the latest digest; the Trash frees only when emptied.
  const cleaned = data.digest?.cleanup;
  $("freed-fact").hidden = !cleaned;
  if (cleaned) {
    $("freed-week").textContent = bytes(cleaned.rules_bytes || 0);
    $("freed-fact").title = `Cleanup rules, week to ${timeLabel(data.digest.ts)}${cleaned.trash_bytes ? ` · ${bytes(cleaned.trash_bytes)} moved to the Trash` : ""}`;
  }
  digestPanel(state.freshDigest || data.digest, !!state.freshDigest);
  const items = data.alerts || [];
  $("alert-list").replaceChildren(
    ...(items.length
      ? items.map((a) => {
          const row = el("div", "alert-item");
          row.append(el("span", "kicker", `${ALERT_KINDS[a.kind] || a.kind} · ${ago(a.ts)}${a.sent ? "" : state.platform === "linux" ? " · recorded only" : " · not shown"}`), el("span", null, a.message));
          row.title = a.message;
          return row;
        })
      : [empty("No alerts. Diskline notifies you when space runs low.")]),
  );
}
function digestPanel(digest, fresh) {
  const host = $("digest");
  if (!digest) return host.replaceChildren(empty("The first digest comes after a week of samples"));
  host.replaceChildren(
    el("div", "hint", `${fresh ? "Built" : "Weekly digest"} ${timeLabel(digest.ts)} · since ${timeLabel(digest.since)}`),
    ...digest.lines.map((line) => {
      const p = el("p", null, line);
      p.title = line;
      return p;
    }),
  );
}
$("digest-now").onclick = () =>
  work($("digest-now"), async () => {
    state.freshDigest = (await api("/api/digest")).digest;
    digestPanel(state.freshDigest, true);
  });
function cameBack(items) {
  return items.map((item) => {
    const line = el("div", "audit-line back");
    const back = el("span", "sure-amount");
    back.append(sure(item), el("span", null, `Came back · ${bytes(item.regrown, true)}`));
    line.append(el("time", null, timeLabel(item.cleaned_at)), el("span", null, item.message), back);
    line.title = item.basis ? `${item.message}\n${SURE[item.certainty]} · ${item.basis}` : item.message;
    return line;
  });
}
async function alertSettings() {
  const data = await api("/api/alerts");
  const toggles = el("div", "alert-toggles"),
    numbers = el("div", "fields alert-fields");
  for (const field of data.fields) {
    const value = data.settings[field.key];
    const input = el("input");
    input.name = field.key;
    if (typeof field.default === "boolean") {
      input.type = "checkbox";
      input.checked = value;
      const label = el("label", "toggle");
      label.append(input, el("span", null, field.label));
      toggles.append(label);
    } else {
      Object.assign(input, { type: "number", min: field.min, max: field.max, step: 1, required: true, value });
      const label = el("label", null, field.label);
      label.append(input);
      numbers.append(label);
    }
  }
  const actions = el("div", "dialog-actions");
  actions.append(el("button", "primary", "Save alerts"));
  $("alert-form").replaceChildren(toggles, numbers, actions);
}
$("alert-form").onsubmit = (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  work(form.querySelector(".primary"), async () => {
    const payload = {};
    for (const input of form.querySelectorAll("input[name]")) payload[input.name] = input.type === "checkbox" ? input.checked : Number(input.value);
    await api("/api/alerts/settings", payload);
    notice("Alert settings saved");
    await alertSettings();
  });
};

/* ---------- menu bar ---------- */
async function menubarSettings() {
  const data = await api("/api/menubar?view=label");
  const app = data.app;
  const box = $("menubar-shown");
  box.checked = data.shown;
  box.disabled = !app.installed;
  $("menubar-state").textContent = !app.installed ? "Not installed" : !data.shown ? "Off" : app.running ? "Running" : "Not running";
  $("menubar-start").hidden = !(app.installed && data.shown && !app.running);
  $("menubar-note").textContent = !app.installed
    ? "Run ./diskline install to add Diskline.app to ~/Applications."
    : data.shown && !app.running
      ? "It was quit and comes back at your next login. Start brings it back now."
      : "Free space and alerts at a glance. Starts when you log in. Not showing? Allow Diskline in System Settings › Menu Bar.";
}
async function showInMenuBar(shown) {
  await api("/api/menubar/settings", { shown });
  // The app reads the setting at once; give it a moment to check in.
  setTimeout(() => menubarSettings().catch(() => {}), 2500);
}
$("menubar-shown").onchange = async (event) => {
  const box = event.target;
  try {
    await showInMenuBar(box.checked);
    notice(box.checked ? "Diskline is shown in the menu bar" : "Diskline is no longer shown in the menu bar");
  } catch (error) {
    box.checked = !box.checked;
    notice(error.message);
  }
};
$("menubar-start").onclick = () => work($("menubar-start"), () => showInMenuBar(true));
/* ---------- settings ---------- */
// One dialog for alerts, the menu bar and the theme: the gear in the sidebar,
// ⌘K, #settings, #settings=alerts|menubar|theme, and the older #rules=alerts
// and #rules=menubar (the Mac app and the menu bar link there).
const SETTINGS_SECTIONS = ["alerts", "menubar", "theme"];
async function openSettings(section) {
  const box = $("settings");
  if (!box.open) {
    if ($("palette").open) $("palette").close();
    for (const d of document.querySelectorAll("dialog[open]")) if (d !== box) return;
    box.showModal();
  }
  await knowPlatform().catch(() => {});
  await Promise.all([alertSettings(), state.platform === "linux" ? null : menubarSettings().catch(() => {})]);
  if (SETTINGS_SECTIONS.includes(section)) highlight(section);
}
// Closing leaves the settings link behind, so the same link opens it again.
$("settings").addEventListener("close", () => {
  const [view] = location.hash.slice(1).split("=");
  if (view === "settings" || (view === "rules" && SETTINGS_SECTIONS.includes(state.settingsLink))) {
    const back = view === "settings" ? `#${state.view}` : "#rules";
    history.replaceState(history.state, "", back === "#space" && state.path ? `#space=${encodeURIComponent(state.path)}` : back);
  }
  state.settingsLink = null;
});
$("settings-open").onclick = () => openSettings().catch((e) => notice(e.message));
// Scroll to the part a link named (#rules=menubar, #rules=<scope>) and mark it.
function highlight(anchor) {
  const target = [...document.querySelectorAll("[data-anchor]")].find((node) => node.dataset.anchor === anchor);
  if (!target) return;
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  target.scrollIntoView({ block: target.closest("dialog") ? "nearest" : "center", behavior: still ? "auto" : "smooth" });
  target.classList.add("flash");
  setTimeout(() => target.classList.remove("flash"), 1800);
}

/* ---------- agent ---------- */
const TOOLS = [
  ["disk_status", "Capacity, collector and scan status"],
  ["disk_history", "Capacity history"],
  ["folder_sizes", "Folder and child sizes with changes"],
  ["folder_changes", "Where space changed over a period"],
  ["folder_history", "Size history of one folder"],
  ["largest_files", "Largest files"],
  ["active_folders", "Active folders in the last hour"],
  ["hidden_space", "Space the folder scan cannot see"],
  ["top_writers", "Processes ranked by bytes written"],
  ["agent_sessions", "Coding-agent sessions by bytes written"],
  ["cleanup_rules", "Cleanup rules and available scopes"],
  ["cleanup_targets", "Cleanup targets on this Mac"],
  ["preview_cleanup", "Preview a rule's candidates"],
  ["cleanup_history", "Cleanup history"],
  ["preview_trash", "Check items before the Trash"],
  ["explain_path", "What deleting a path frees and may lose"],
  ["draft_cleanup_rule", "Create or revise a disabled rule", true],
  ["delete_cleanup_rule", "Delete a rule, no files", true],
  ["enable_cleanup_rule", "Enable a previewed rule", true],
  ["pause_cleanup_rule", "Pause a rule", true],
  ["move_to_trash", "Move previewed items to the Trash", true],
  ["request_scan", "Start a full scan", true],
  ["set_protected_access", "Allow or stop protected folders", true],
  ["full_disk_access", "Check or open Full Disk Access", true],
  ["disk_forecast", "When free space runs out"],
  ["recent_alerts", "Recent alerts and their settings"],
  ["weekly_digest", "Weekly summary"],
  ["set_alert_settings", "Change alert thresholds", true],
  ["folder_labels", "Folder labels and categories"],
  ["unlabeled_folders", "Largest folders without a label"],
  ["set_folder_label", "Label a folder", true],
  ["remove_folder_label", "Remove an agent's label", true],
  ["list_claims", "Folders agents claimed, and which can go"],
  ["claim_path", "Claim a folder for a task", true],
  ["renew_claim", "Extend a claim", true],
  ["release_claim", "End a claim: done or keep", true],
];
const MAC_TOOLS = new Set(["set_protected_access", "full_disk_access"]);
async function agentLabels() {
  const data = await api("/api/labels?source=agent");
  $("agent-label-count").textContent = data.labels.length ? counted(data.labels.length, "label") : "";
  $("agent-labels").replaceChildren(
    ...(data.agent_changes.length ? data.agent_changes.map(agentChange) : [empty("No labels from agents yet")]),
  );
}
function agentChange(c) {
  const row = el("div", "agent-label");
  const where = el("button", "where");
  where.type = "button";
  where.append(el("span", "name", base(c.path)), el("span", "sub", whereOf(c.path)));
  where.onclick = () => reveal(c.path);
  const tag = labelTag(c.after || c.before);
  if (!c.after) tag.classList.add("gone");
  // Not undoable: the owner changed the label after the agent.
  const what = !c.undoable
    ? c.current
      ? `You changed it to ${c.current.label}`
      : "You removed it"
    : c.action === "removed"
      ? "Removed"
      : c.action === "changed"
        ? `Was ${c.before.label}`
        : "Added";
  const undo = c.undoable
    ? button("Undo", "ghost", async () => {
        await api("/api/label/undo", { id: c.id });
        notice(c.action === "removed" ? "Label restored" : "Agent's change undone");
        await agentLabels();
      })
    : el("span");
  row.append(el("time", null, ago(c.ts)), where, tag, el("span", "what", what), undo);
  return row;
}
/* ---------- path claims ---------- */
// Folders agents claimed for a task (claim_path): state, time left on the
// lease, size and holder. Purpose, client and process names come from agents
// and programs: text nodes and titles only, never HTML.
const CLAIM_STATES = {
  active: ["Active", "The lease runs"],
  expiring: ["Expiring", "Last tenth of the lease"],
  expired: ["Expired", "The lease ended"],
  released: ["Released", "Released as done"],
  reclaimable: ["Reclaimable", "Every check passed. Review it in the Trash preview."],
  blocked: ["Blocked", "Ended, but a check fails"],
  kept: ["Kept", "Released to keep; the folder stays"],
  reclaimed: ["Reclaimed", "Moved to the Trash"],
  gone: ["Gone", "The folder is gone"],
};
const CLAIM_ORDER = ["reclaimable", "blocked", "expiring", "active", "expired", "released", "gone", "kept", "reclaimed"];
function claimKey(c) {
  return c.reclaim ? (c.reclaim.ready ? "reclaimable" : "blocked") : c.state;
}
function leaseSpan(seconds) {
  const s = Math.abs(seconds);
  if (s >= 2 * 86400) return `${Math.round(s / 86400)} days`;
  if (s >= 2 * 3600) return `${Math.round(s / 3600)} h`;
  return `${Math.max(1, Math.round(s / 60))} min`;
}
function claimLease(c, key) {
  const box = el("div", `lease ${key}`);
  const track = el("span", "track"),
    fill = el("i");
  const now = Date.now() / 1000,
    left = c.expires - now;
  const open = c.state === "active" || c.state === "expiring";
  fill.style.width = open ? `${Math.max(2, Math.min(100, (100 * left) / (c.ttl_hours * 3600)))}%` : "0";
  track.append(fill);
  const text = open
    ? `${leaseSpan(left)} left`
    : c.state === "expired"
      ? `Expired ${leaseSpan(left)} ago`
      : c.state === "released"
        ? `Released ${ago(c.released)}`
        : c.state === "kept"
          ? `Kept ${ago(c.released)}`
          : c.state === "reclaimed"
            ? `Trash ${ago(c.closed)}`
            : "Folder gone";
  box.append(track, el("span", "when", text));
  box.title = `${c.ttl_hours} h lease · until ${timeLabel(c.expires)}${c.renewals ? ` · renewed ${counted(c.renewals, "time")}` : ""}`;
  return box;
}
function claimHolder(c) {
  // Every process that held the claim must be gone; a done release waives the releaser.
  const all = [c.holder, ...(c.others || [])];
  const counted = c.closed ? [] : all.filter((h) => !(c.state === "released" && h.released));
  const run = counted.some((h) => h.running === true) ? "on" : counted.some((h) => h.running == null) ? "unknown" : "off";
  const name = c.holder.client || c.holder.process || "agent";
  const chip = el("span", `holder ${run}`);
  chip.append(el("i"), el("span", null, all.length > 1 ? `${name} +${all.length - 1}` : name));
  const said = (h) => (c.closed ? "claim closed" : h.released && c.state === "released" ? "released it" : h.running === true ? "running" : h.running === false ? "exited" : "unknown");
  chip.title = all
    .map((h, n) => {
      const who = h.client || h.process || "agent";
      const role = n ? ` (${h.as === "release" ? "released" : "renewed"})` : "";
      return [`${who}${role} · ${said(h)}`, h.pid ? `pid ${h.pid}${h.process && h.process !== who ? ` (${h.process})` : ""}` : null, n ? null : h.cwd].filter(Boolean).join(" · ");
    })
    .join("\n");
  return chip;
}
function claimRow(c) {
  const key = claimKey(c);
  const row = el("div", `claim ${key}`);
  const [title, meaning] = CLAIM_STATES[key];
  const badge = el("span", `claim-state ${key}`, title);
  badge.title = meaning;
  const where = el("button", "where");
  where.type = "button";
  const head = el("span", "head");
  head.append(el("span", "name", base(c.path)), el("span", "sub", disp(dirOf(c.path))));
  where.append(head, el("span", "purpose", c.purpose));
  const blockers = c.reclaim?.blockers || [];
  if (blockers.length) {
    const why = el("span", "why", blockers.length > 1 ? `${blockers[0]} · +${blockers.length - 1}` : blockers[0]);
    where.append(why);
  } else if (c.note) where.append(el("span", "why", c.note));
  where.title = [c.path, c.purpose, ...blockers].join("\n");
  where.onclick = () => (["reclaimed", "gone"].includes(c.state) ? null : reveal(c.path));
  const gone = c.state === "gone" || c.state === "reclaimed";
  const size = el("span", "size", bytes(gone ? null : c.size?.bytes));
  if (gone && c.size?.bytes != null) size.title = `Last measured ${bytes(c.size.bytes)}`;
  else if (c.size && !c.size.complete) size.title = "Too many files to count";
  const act = key === "reclaimable" ? button("Review", "ghost", () => confirmTrash([c.path])) : el("span");
  row.append(badge, where, claimLease(c, key), size, claimHolder(c), act);
  return row;
}
async function agentClaims() {
  const data = await api("/api/claims");
  const s = data.summary;
  const list = [...data.claims].sort((a, b) => CLAIM_ORDER.indexOf(claimKey(a)) - CLAIM_ORDER.indexOf(claimKey(b)) || b.created - a.created);
  $("claim-count").textContent = s.open ? `${count(s.open)} open` : "";
  $("claim-sum").replaceChildren();
  if (s.reclaimable) {
    const sum = el("span", "ready", `${count(s.reclaimable)} reclaimable · ${bytes(s.reclaimable_bytes)}`);
    $("claim-sum").append(sum);
  }
  const more = data.total > data.claims.length ? [empty(`+${count(data.total - data.claims.length)} more in list_claims`)] : [];
  $("claims").replaceChildren(...(list.length ? [...list.map(claimRow), ...more] : [empty("No claims. Agents claim the folders they make with claim_path.")]));
}
async function agent() {
  await knowPlatform();
  const linux = state.platform === "linux";
  $("config").textContent = JSON.stringify(await api("/api/mcp"), null, 2);
  $("config-hint").hidden = !linux;
  // Claims check processes, files and git: they load on their own.
  agentClaims().catch((e) => $("claims").replaceChildren(empty(e.message)));
  await Promise.all([agentSessions(), agentLabels()]);
  $("agent-removal").checked = (await api("/api/agent")).removal;
  // Reading tools first, then the ones that change something.
  const tools = TOOLS.filter(([key]) => !linux || !MAC_TOOLS.has(key));
  $("tool-count").textContent = counted(tools.length, "tool");
  const part = (title, list) => {
    const head = el("div", "sub-head");
    head.append(el("span", null, title), el("span", "c", count(list.length)));
    return [
      head,
      ...list.map(([key, desc, write]) => {
        if (linux && key === "cleanup_targets") desc = "Cleanup targets on this host";
        const row = el("div", `tool ${write ? "write" : ""}`);
        row.append(el("code", null, key), el("span", null, desc));
        return row;
      }),
    ];
  };
  $("tools").replaceChildren(
    ...part("Read", tools.filter((t) => !t[2])),
    ...part("Write", tools.filter((t) => t[2])),
  );
}
$("agent-removal").onchange = async (event) => {
  const box = event.target;
  try {
    box.checked = (await api("/api/agent/settings", { removal: box.checked })).removal;
    notice(box.checked ? "Agents can now enable rules and move items to the Trash" : "Agents can no longer enable rules or move items to the Trash");
  } catch (error) {
    box.checked = !box.checked;
    notice(error.message);
  }
};
$("copy").onclick = () =>
  work($("copy"), async () => {
    await navigator.clipboard.writeText($("config").textContent);
    notice("MCP config copied");
  });

/* ---------- command palette ---------- */
// ⌘K or Search: views, the largest Home folders, and what other parts add
// through window.dlPalette, an array of functions that each return
// [{group, label, hint, run}]. Typing filters; ↑↓ move, Enter runs, Esc closes.
window.dlPalette = window.dlPalette || [];
const palette = { items: [], shown: [], at: 0, folders: null };
const PALETTE_VIEWS = [
  ["overview", "Overview"],
  ["space", "Space"],
  ["changes", "Changes"],
  ["rules", "Cleanup"],
  ["agent", "Agent"],
];
function paletteItems() {
  const items = PALETTE_VIEWS.map(([view, label]) => ({
    group: "Go to",
    label,
    hint: view === state.view ? "Open" : "",
    view,
    run: () => go(view, view === "space" ? state.path : null),
  }));
  items.push({ group: "Go to", label: "Settings", hint: "Alerts, menu bar, theme", settings: true, run: () => openSettings() });
  for (const k of palette.folders || [])
    items.push({ group: "Folders", label: disp(k.path), hint: bytes(sized(k)), folder: true, run: () => (k.kind === "d" ? go("space", k.path) : reveal(k.path)) });
  items.push({ group: "Actions", label: "Scan now", hint: "Full scan", run: () => $("rescan").click() });
  items.push({ group: "Actions", label: "Switch theme", hint: savedTheme(), run: () => chooseTheme(THEMES[(THEMES.indexOf(savedTheme()) + 1) % THEMES.length]) });
  for (const source of window.dlPalette) {
    try {
      const more = typeof source === "function" ? source() : null;
      if (!Array.isArray(more)) continue;
      for (const it of more)
        if (it && it.label && typeof it.run === "function")
          items.push({ group: String(it.group || "More"), label: String(it.label), hint: it.hint === null || it.hint === undefined ? "" : String(it.hint), run: it.run });
    } catch (error) {
      console.warn("Command palette source failed", error);
    }
  }
  return items;
}
// Folders for the palette: the overview's Home children, else read once.
function paletteFolders(home) {
  palette.folders = (home?.children || []).filter((k) => sized(k) > 0).slice(0, 10);
}
async function loadPaletteFolders() {
  if (palette.folders || !state.home) return;
  const data = await api(`/api/space?path=${encodeURIComponent(state.home)}&window=24h`);
  paletteFolders(data);
  if ($("palette").open) {
    palette.items = paletteItems();
    drawPalette();
  }
}
function paletteIcon(it) {
  if (it.view) {
    const nav = document.querySelector(`nav[aria-label=Main] [data-view="${it.view}"] svg`);
    if (nav) return nav.cloneNode(true);
  }
  if (it.settings) return $("settings-open").querySelector("svg").cloneNode(true);
  if (it.folder) return icon(ICONS.folder);
  if (it.group === "Run") return icon(ICONS.play);
  return icon(["M8 5.5l4.5 4.5L8 14.5"]);
}
function drawPalette() {
  const words = $("palette-q").value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const hits = palette.items.filter((it) => {
    const text = `${it.label} ${it.hint} ${it.group}`.toLowerCase();
    return words.every((w) => text.includes(w));
  });
  // Grouped in the order groups first appear, so the arrow keys follow the list.
  const groups = [...new Set(hits.map((it) => it.group))];
  palette.shown = groups.flatMap((g) => hits.filter((it) => it.group === g));
  palette.at = Math.min(palette.at, Math.max(0, palette.shown.length - 1));
  const nodes = [];
  let group = null;
  palette.shown.forEach((it, i) => {
    if (it.group !== group) {
      group = it.group;
      const head = el("div", "pg", group);
      head.setAttribute("role", "presentation");
      nodes.push(head);
    }
    const row = el("div", "pi");
    row.id = `palette-${i}`;
    row.setAttribute("role", "option");
    row.setAttribute("aria-selected", String(i === palette.at));
    row.append(paletteIcon(it), el("span", "pl", it.label), el("span", "ph", it.hint));
    row.onclick = () => runPalette(i);
    row.onpointermove = () => {
      if (palette.at !== i) markPalette(i, false);
    };
    nodes.push(row);
  });
  $("palette-items").replaceChildren(...(nodes.length ? nodes : [empty("No matches")]));
  markPalette(palette.at, true);
}
function markPalette(i, scroll) {
  palette.at = i;
  for (const row of $("palette-items").querySelectorAll(".pi")) row.setAttribute("aria-selected", String(row.id === `palette-${i}`));
  const row = $(`palette-${i}`);
  if (row) {
    $("palette-q").setAttribute("aria-activedescendant", row.id);
    if (scroll) row.scrollIntoView({ block: "nearest" });
  } else $("palette-q").removeAttribute("aria-activedescendant");
}
function openPalette() {
  const box = $("palette");
  if (box.open) return box.close();
  if (document.querySelector("dialog[open]")) return;
  palette.items = paletteItems();
  palette.at = 0;
  $("palette-q").value = "";
  drawPalette();
  box.showModal();
  $("palette-q").focus();
  loadPaletteFolders().catch(() => {});
}
function runPalette(i) {
  const it = palette.shown[i];
  if (!it) return;
  $("palette").close();
  try {
    const done = it.run();
    if (done && typeof done.catch === "function") done.catch((e) => notice(e.message));
  } catch (error) {
    notice(error.message);
  }
}
$("palette-open").onclick = openPalette;
$("palette-q").oninput = () => {
  palette.at = 0;
  drawPalette();
};
$("palette-q").onkeydown = (e) => {
  const n = palette.shown.length;
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    if (n) markPalette((palette.at + (e.key === "ArrowDown" ? 1 : n - 1)) % n, true);
  } else if (e.key === "Enter") {
    e.preventDefault();
    runPalette(palette.at);
  }
};
// A click on the backdrop closes it.
$("palette").onclick = (e) => {
  if (e.target === $("palette")) $("palette").close();
};
document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
    e.preventDefault();
    openPalette();
  }
});

/* ---------- navigation ---------- */
// Every view and folder is a hash, so the page's own history is the app's.
// History cannot say whether it can go back or forward, so each entry
// carries its place (at) and visits keep the last place (end) and what
// each place showed: a new place after Back drops the ones ahead of it, as
// in a browser. Visits outlive a reload (⌘R) in sessionStorage.
const visits = (() => {
  let saved = {};
  try {
    saved = JSON.parse(sessionStorage.getItem("diskline.visits") || "{}");
  } catch {}
  const at = Number.isInteger(history.state?.at) ? history.state.at : 0;
  if (!Number.isInteger(history.state?.at)) history.replaceState({ at }, "", location.href);
  const end = Number.isInteger(saved.end) && saved.end >= at ? saved.end : at;
  return { at, end, labels: Array.isArray(saved.labels) ? saved.labels.slice(0, end + 1) : [] };
})();
function moved() {
  const at = history.state?.at;
  if (Number.isInteger(at)) visits.at = at;
  else {
    visits.at += 1;
    visits.end = visits.at;
    visits.labels.length = visits.at;
    history.replaceState({ at: visits.at }, "", location.href);
  }
}
function showTrail() {
  const back = $("back"),
    forward = $("forward");
  back.disabled = visits.at <= 0;
  forward.disabled = visits.at >= visits.end;
  const before = visits.labels[visits.at - 1],
    after = visits.labels[visits.at + 1];
  back.title = before && !back.disabled ? `Back to ${before} (⌘[)` : "Back (⌘[)";
  forward.title = after && !forward.disabled ? `Forward to ${after} (⌘])` : "Forward (⌘])";
  try {
    sessionStorage.setItem("diskline.visits", JSON.stringify({ end: visits.end, labels: visits.labels }));
  } catch {}
}
$("back").onclick = () => visits.at > 0 && history.back();
$("forward").onclick = () => visits.at < visits.end && history.forward();
document.addEventListener("keydown", (e) => {
  if (!e.metaKey || e.altKey || e.ctrlKey || e.shiftKey || document.querySelector("dialog[open]")) return;
  const key = e.code === "BracketLeft" ? "[" : e.code === "BracketRight" ? "]" : e.key;
  if (key === "[") {
    e.preventDefault();
    $("back").click();
  } else if (key === "]") {
    e.preventDefault();
    $("forward").click();
  }
});
function go(view, path) {
  const hash = view === "space" && path ? `#space=${encodeURIComponent(path)}` : `#${view}`;
  if (location.hash === hash) render().catch((e) => notice(e.message));
  else location.hash = hash;
}
function parseHash() {
  const raw = location.hash.slice(1);
  const [view, arg] = raw.split("=");
  const section = arg ? decodeURIComponent(arg) : null;
  state.settingsLink = null;
  // Settings open over the view already shown; #rules=alerts|menubar over Cleanup.
  if (view === "settings") {
    state.settingsLink = section || "open";
    return state.view;
  }
  if (view === "space" && arg) state.path = section;
  const settings = view === "rules" && SETTINGS_SECTIONS.includes(section);
  if (settings) state.settingsLink = section;
  state.anchor = view === "rules" && arg && !settings ? section : null;
  return TITLES[view] ? view : "overview";
}
async function render() {
  const view = parseHash();
  if (view !== state.view) {
    $("drawer").hidden = true;
    $("body").scrollTop = 0;
  }
  state.view = view;
  document.body.dataset.view = view;
  for (const section of document.querySelectorAll(".view")) section.hidden = section.id !== view;
  for (const b of document.querySelectorAll("[data-view]")) {
    if (b.dataset.view === view) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  $("title").textContent = TITLES[view];
  document.title = `${TITLES[view]} · Diskline`;
  visits.labels[visits.at] = view === "space" ? `${TITLES.space} · ${disp(state.path)}` : TITLES[view];
  showTrail();
  tray();
  if (view === "overview") await overview();
  else if (view === "space") await space();
  else if (view === "changes") await changes();
  else if (view === "rules") {
    const link = state.settingsLink;
    await rules();
    if (state.anchor) highlight(state.anchor);
    if (link) await openSettings(link);
  } else await agent();
  if (state.settingsLink && view !== "rules") await openSettings(state.settingsLink);
}
for (const b of document.querySelectorAll("[data-view]")) b.onclick = () => go(b.dataset.view, b.dataset.view === "space" ? state.path : null);
$("rescan").onclick = () =>
  work($("rescan"), async () => {
    await api("/api/scan", {});
    notice("Full scan started. It takes a few minutes.");
    setTimeout(() => refreshStatus().catch(() => {}), 1500);
  });
$("newrule").onclick = () => editRule(null);
for (const b of document.querySelectorAll("[data-close]")) b.onclick = () => b.closest("dialog").close();
for (const b of $("hours").querySelectorAll("button"))
  b.onclick = () =>
    work(b, async () => {
      state.hours = Number(b.dataset.hours);
      pressed("hours", "hours", state.hours);
      await overview();
    });
for (const b of $("modes").querySelectorAll("button"))
  b.onclick = () =>
    work(b, async () => {
      state.mode = b.dataset.mode;
      pressed("modes", "mode", state.mode);
      await overview();
    });
for (const b of $("space-window").querySelectorAll("button"))
  b.onclick = () =>
    work(b, async () => {
      state.spaceWindow = b.dataset.window;
      pressed("space-window", "window", state.spaceWindow);
      await space();
    });
for (const b of $("change-window").querySelectorAll("button"))
  b.onclick = () =>
    work(b, async () => {
      state.changeWindow = b.dataset.window;
      pressed("change-window", "window", state.changeWindow);
      await changes();
    });
for (const b of $("sess-window").querySelectorAll("button"))
  b.onclick = () =>
    work(b, async () => {
      state.sessWindow = b.dataset.window;
      pressed("sess-window", "window", state.sessWindow);
      await agentSessions();
    });
window.addEventListener("hashchange", () => {
  moved();
  render().catch((e) => notice(e.message));
});
setInterval(() => {
  if (document.hidden) return;
  if (state.view === "overview") overview().catch(() => {});
  else refreshStatus().catch(() => {});
  if (state.view === "agent") agentSessions().catch(() => {});
}, 30000);
setInterval(() => {
  if (!document.hidden && state.scanning) refreshStatus().catch(() => {});
}, 5000);
render().catch((e) => notice(e.message));
refreshStatus().catch(() => {});
titleBar();

// In the Mac window the sidebar's top row and the header are its title bar:
// tell the app where they are, less their buttons, whenever the layout moves.
function titleBar() {
  const bridge = window.webkit?.messageHandlers?.diskline;
  if (!bridge || document.documentElement.dataset.shell !== "mac") return;
  const bars = [...document.querySelectorAll("[data-drag]")];
  const rects = (els) =>
    els
      .map((e) => e.getBoundingClientRect())
      .filter((r) => r.width > 0 && r.height > 0)
      .map((r) => [r.left, r.top, r.width, r.height].map(Math.round));
  let queued = false;
  const send = () => {
    queued = false;
    const holes = bars.flatMap((b) => [...b.querySelectorAll("button, a, input, select, textarea, [role='button'], [tabindex]")]);
    bridge.postMessage({ action: "drag", areas: rects(bars).slice(0, 16), holes: rects(holes).slice(0, 64) });
  };
  const queue = () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(send);
  };
  new ResizeObserver(queue).observe(document.body);
  for (const b of bars) new MutationObserver(queue).observe(b, { subtree: true, childList: true, attributes: true });
  window.addEventListener("hashchange", queue);
  queue();
}
