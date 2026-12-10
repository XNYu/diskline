"use strict";
// The menu bar popover. The native shell (native/menubar) loads this page in
// its popover and calls disklineRefresh() each time the popover opens. In a
// plain browser the page works on its own; links open the dashboard in a tab.
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const DAY = 86400;
const bridge = window.webkit?.messageHandlers?.diskline;
let loading = null,
  messageTimer,
  lastHeight = 0;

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
// Binary units, as on the dashboard.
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
// The big number and its unit, formatted exactly as bytes() and the dashboard: "79.8" "GiB".
function split(value) {
  if (value === null || value === undefined) return ["—", "GiB"];
  const [number, unit] = bytes(Math.max(0, value)).split(" ");
  return [number, unit];
}
function count(n) {
  return n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1e4 ? `${Math.round(n / 1e3)}K` : String(n ?? 0);
}
function ago(ts) {
  const s = Date.now() / 1000 - ts;
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < DAY) return `${Math.round(s / 3600)} hr ago`;
  return new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric" }).format(ts * 1000);
}
function notice(text) {
  clearTimeout(messageTimer);
  $("msg").textContent = text;
  $("msg").hidden = false;
  messageTimer = setTimeout(() => ($("msg").hidden = true), 6000);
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
// Open the dashboard: in the shell's window, or in a browser tab.
function show(hash = "") {
  if (bridge) bridge.postMessage({ action: "open", hash });
  else window.open(`/${hash}`, "_blank", "noopener");
}
function spaceAt(path) {
  return `#space=${encodeURIComponent(path)}`;
}

/* ---------- sections ---------- */
function header(d) {
  const dot = $("dot"),
    age = $("age");
  dot.className = "mb-dot";
  if (!d) age.textContent = "Offline";
  else if (d.scanning) {
    dot.classList.add("busy");
    age.textContent = "Scanning";
  } else if (!d.sample) age.textContent = "Waiting for a sample";
  else if (d.stale) {
    dot.classList.add("stale");
    age.textContent = "Samples are stale";
  } else {
    dot.classList.add("on");
    age.textContent = ago(d.sample.ts);
  }
}
function hero(d) {
  const sample = d.sample;
  const [number, unit] = split(sample ? sample.free : null);
  $("free").textContent = number;
  $("free").classList.toggle("low", d.alert?.kind === "low_space");
  $("unit").textContent = unit;
  $("total").textContent = sample ? `of ${bytes(sample.total)}` : "";
}
// Folder hues as on the Overview: lime stays for free space only.
const HUES = { "/Applications": 190, "/System": 75, "/Library": 35, "/private": 285, "/opt": 245 };
const MORE_HUES = [210, 120, 300, 55, 260, 170];
function capacity(parts) {
  const total = parts.reduce((a, p) => a + p.bytes, 0) || 1;
  let next = 0;
  const looks = parts.map((p, i) => {
    if (p.kind === "folder") {
      const hue = i === 0 ? 152 : HUES[p.path] ?? MORE_HUES[next++ % MORE_HUES.length];
      return { color: `oklch(66% 0.1 ${hue})` };
    }
    if (p.kind === "other") return { color: "oklch(66% 0.1 330)" };
    if (p.kind === "hidden") return { cls: "hatch" };
    if (p.kind === "volumes") return { cls: "hatch vols" };
    return { cls: "free" };
  });
  $("bar").replaceChildren(
    ...parts.map((p, i) => {
      const seg = el("i", looks[i].cls);
      seg.style.flex = `${p.bytes / total} 0 0`;
      if (looks[i].color) seg.style.background = looks[i].color;
      seg.title = `${p.label} · ${bytes(p.bytes)}`;
      // Folders open in Space; hidden space and volumes are explained on the Overview.
      if (p.kind !== "free") {
        seg.dataset.open = "";
        seg.onclick = () => show(p.path ? spaceAt(p.path) : "");
      }
      return seg;
    }),
  );
  $("bar").setAttribute("aria-label", parts.map((p) => `${p.label} ${bytes(p.bytes)}`).join(", "));
}
function scan(d) {
  $("rescan").disabled = !!d.scanning;
  $("scan").hidden = !d.scan;
  if (!d.scan) return;
  $("scan-kind").textContent = d.scan.kind === "full" ? "Full scan" : "Incremental scan";
  const share = d.scan.total ? Math.min(98, Math.round((100 * d.scan.files) / d.scan.total)) : null;
  $("scan-pct").textContent = share === null ? `${count(d.scan.files)} files` : `${share}%`;
  $("scan-meter").style.width = share === null ? "30%" : `${share}%`;
}
// A low-space or forecast alert, in the words of the notification.
function alerted(d) {
  $("alert").hidden = !d.alert;
  if (d.alert) $("alert-text").textContent = d.alert.message;
}
function target(d) {
  const t = d.target;
  $("target").hidden = !t;
  if (!t) return;
  // The size is what its folders hold now; a rule frees what qualifies.
  $("target-name").textContent = t.name;
  const where = t.folders ? `${t.folders} ${t.folders === 1 ? "folder" : "folders"}` : t.path;
  $("target-sub").textContent = where ? `${bytes(t.bytes)} in ${where}` : bytes(t.bytes);
  $("target").title = $("target-sub").textContent;
  $("target-go").onclick = () => show(`#rules=${encodeURIComponent(t.scope)}`);
}
// A rule whose latest runs failed: one line, it opens that rule.
function failing(d) {
  const list = d.failing || [],
    f = list[0];
  $("fail").hidden = !f;
  if (!f) return;
  const more = list.length - 1;
  $("fail-text").textContent = more ? `${f.name} +${more}` : f.name;
  $("fail-runs").textContent = `failed ${f.runs}×`;
  $("fail").title = f.reason || "";
  $("fail").setAttribute("aria-label", `${f.name} failing, ${f.runs} ${f.runs === 1 ? "run" : "runs"} in a row${more ? `, ${more} more` : ""}`);
  $("fail").onclick = () => show(`#rules=${encodeURIComponent(f.scope)}`);
}
// The 24-hour change of free space.
function dayChange(d) {
  const day = d.free_day;
  const chip = $("day");
  chip.textContent = day === null || day === undefined ? "" : `${bytes(day, true)} free · 24h`;
  chip.title = "Change of free space in 24 hours";
  chip.classList.toggle("less", day < -(2 ** 20));
  chip.classList.toggle("more", day > 2 ** 20);
}
// How sure a change is, with the dashboard's glyphs: a half dot for likely
// (which items belong together is inferred), a dashed ring for an estimate
// (part of the change was not seen). Measured rows carry no mark.
const SURE = { likely: "Likely", estimate: "Estimate" };
function sure(entry) {
  const level = entry.certainty;
  if (!SURE[level]) return null;
  const mark = el("span", `sure ${level}`);
  const glyph = svg("svg", { viewBox: "0 0 12 12", "aria-hidden": "true" });
  if (level === "likely") glyph.append(svg("circle", { cx: 6, cy: 6, r: 4, class: "ring" }), svg("path", { d: "M6 2a4 4 0 0 0 0 8z", class: "solid" }));
  else glyph.append(svg("circle", { cx: 6, cy: 6, r: 4, class: "ring dashed" }));
  mark.append(glyph);
  const text = entry.basis ? `${SURE[level]} · ${entry.basis}` : SURE[level];
  mark.title = text;
  mark.setAttribute("role", "img");
  mark.setAttribute("aria-label", text);
  return mark;
}
// The three largest changes of the last 24 hours, under their heading.
function grew(d) {
  const host = $("grew");
  const head = el("div", "mb-h", "Grew · 24h");
  if (!d.baseline) return host.replaceChildren(head, el("div", "mb-empty", "Shown after the first scan"));
  if (!d.grew.length) return host.replaceChildren(head, el("div", "mb-empty", "Nothing grew more than 8 MiB"));
  host.replaceChildren(
    head,
    ...d.grew.slice(0, 3).map((g) => {
      const row = el("button", "mb-row");
      row.type = "button";
      row.title = g.label ? `${g.label} · ${g.path}` : g.path;
      if (SURE[g.certainty] && g.basis) row.title += `\n${SURE[g.certainty]} · ${g.basis}`;
      const name = el("span", "mb-name", g.label || g.name);
      const value = el("span", `mb-val ${g.delta > 0 ? "up" : "down"}`, bytes(g.delta, true));
      const mark = sure(g);
      if (mark) value.prepend(mark);
      row.append(name, value);
      row.onclick = () => show(spaceAt(g.open));
      return row;
    }),
  );
}

/* ---------- loading ---------- */
function render(d) {
  header(d);
  hero(d);
  capacity(d.capacity);
  scan(d);
  alerted(d);
  target(d);
  failing(d);
  $("alerts").hidden = !d.alert && !d.target && !(d.failing || []).length;
  dayChange(d);
  grew(d);
}
async function load() {
  if (loading) return loading;
  loading = (async () => {
    try {
      render(await api("/api/menubar"));
      requestAnimationFrame(reportHeight);
    } catch (error) {
      header(null);
      notice(error.message);
    } finally {
      loading = null;
    }
  })();
  return loading;
}
// The shell sizes its popover to the page: the height of what the page holds, never the
// window's (the popover's web view starts taller than its content).
function contentHeight() {
  const body = document.body;
  const style = getComputedStyle(body);
  let bottom = 0;
  for (const child of body.children) if (!child.hidden && child.offsetParent !== null) bottom = Math.max(bottom, child.getBoundingClientRect().bottom);
  return Math.ceil(bottom + parseFloat(style.paddingBottom) - body.getBoundingClientRect().top);
}
function reportHeight() {
  const height = contentHeight();
  document.documentElement.dataset.height = String(height);
  if (bridge && height !== lastHeight) {
    lastHeight = height;
    bridge.postMessage({ action: "height", value: height });
  }
}

$("rescan").onclick = async () => {
  const button = $("rescan");
  button.disabled = true;
  try {
    await api("/api/scan", {});
    notice("Full scan started. It takes a few minutes.");
    setTimeout(load, 1500);
  } catch (error) {
    notice(error.message);
    button.disabled = false;
  }
};
$("open").onclick = () => show("");
$("settings").onclick = () => show("#settings=menubar");
if (bridge) {
  $("quit").hidden = false;
  $("quit").onclick = () => bridge.postMessage({ action: "quit" });
}
window.disklineRefresh = load;
new ResizeObserver(reportHeight).observe(document.body);
setInterval(() => {
  if (!document.hidden) load();
}, 60000);
setInterval(() => {
  if (!document.hidden && !$("scan").hidden) load();
}, 5000);
load();
