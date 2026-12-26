// Shrike front end. Program names and targets come from outside, so they are only ever
// written with textContent - never as HTML.
"use strict";
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

// The menu. An entry with several views shows them as parts at the top of the page.
// Adding a tool later is one entry (or one more view) here plus its section in index.html. Icons are fixed drawings, never outside data.
const TOOLS = [
  { name: "Radar", views: ["radar", "brief"], icon: "M2 8a6 6 0 1 0 12 0a6 6 0 1 0 -12 0M5.5 8a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0M8 8 12.5 4" },
  { name: "Proxy", views: ["proxy", "clean"], icon: "M2 5h9M8 2l3 3-3 3M14 11H5M8 8l-3 3 3 3" },
  { name: "DOM monitor", views: ["dom"], icon: "M3 3h10v10H3zM3 6.5h10M6.5 6.5V13" },
  { name: "Repeater", views: ["repeater", "wsrep"], gap: true, icon: "M2.5 8a5.5 5.5 0 0 1 9.6-3.6L13.5 6M13.5 2.5V6H10M13.5 8a5.5 5.5 0 0 1-9.6 3.6L2.5 10M2.5 13.5V10H6" },
  { name: "Access tests", views: ["accounts"], icon: "M2.7 6a2.3 2.3 0 1 0 4.6 0a2.3 2.3 0 1 0 -4.6 0M8.7 6a2.3 2.3 0 1 0 4.6 0a2.3 2.3 0 1 0 -4.6 0M1.5 13c.4-2 1.7-3 3.5-3s3.1 1 3.5 3M8.5 11c.5-.6 1.4-1 2.5-1 1.800 0 3.100 1 3.500 3" },
  { name: "Fuzzer", views: ["fuzzer"], icon: "M2 4h12M2 8h8M2 12h5M12.5 10v4M10.5 12h4" },
  { name: "PoC and callback", views: ["poc", "callback"], icon: "M2 3h12v8H2zM5.5 14h5M8 11v3" },
  { name: "Target map", views: ["map", "recon", "surface", "builds"], gap: true, icon: "M6.2 3.5a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0M1.7 12.5a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0M10.7 12.5a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0M8 5.3V8M8 8l-4 2.8M8 8l4 2.8" },
  { name: "Checks", views: ["passive", "coverage"], icon: "M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8zM6 8a2 2 0 1 0 4 0a2 2 0 1 0 -4 0" },
  { name: "Workspace", views: ["workspace"], icon: "M3 2h7l3 3v9H3zM10 2v3h3M5.5 8.5h5M5.5 11h5" },
  { name: "Scope and rules", views: ["scope"], gap: true, icon: "M8 1.5 13.5 4v4c0 3-2.3 5.3-5.5 6.5C4.8 13.3 2.5 11 2.5 8V4z" },
  { name: "Decoder", views: ["codec"], icon: "M5.5 4 2 8l3.500 4M10.5 4 14 8l-3.500 4" },
  { name: "Assistant", views: ["chat", "mcp"], icon: "M2 3h12v8H7l-3 3v-3H2z" },
  { name: "Sessions", views: ["sessions"], icon: "M2 3h8v7H2zM6 10v3h8V6h-4" },
];
const PART = { radar: "Scope radar", brief: "Program brief", proxy: "Proxy", clean: "Clean up", repeater: "HTTP", wsrep: "WebSocket", poc: "PoC server", callback: "Callback",
  map: "Map", recon: "Recon", surface: "Functions", builds: "Code changes", passive: "Passive checks", coverage: "Coverage",
  chat: "Chat", mcp: "Connect with MCP" };
const VIEWS = TOOLS.flatMap((t) => t.views);
const entryOf = (view) => TOOLS.find((t) => t.views.includes(view));
function toolIcon(d) {
  const NS = "http://www.w3.org/2000/svg", svg = document.createElementNS(NS, "svg"), path = document.createElementNS(NS, "path");
  svg.setAttribute("viewBox", "0 0 16 16"); svg.setAttribute("aria-hidden", "true"); path.setAttribute("d", d); svg.append(path);
  return svg;
}
function drawRail() {
  for (const t of TOOLS) {
    const b = el("button", "tool" + (t.gap ? " gap" : ""));
    b.dataset.view = t.views[0];
    if (t.views.length > 1) b.title = t.views.map((v) => PART[v]).join(", ");
    b.append(toolIcon(t.icon), el("span", "tool-name", t.name));
    b.addEventListener("click", () => show(t.views[0]));
    $("tools").append(b);
  }
}
function drawParts(view) {
  const t = entryOf(view), box = $("parts");
  const views = t ? t.views : [];
  box.hidden = views.length < 2 || view === "proxy";      // the proxy has tabs of its own, with a button to Clean up
  box.replaceChildren(...(box.hidden ? [] : views.map((v) => {
    const b = el("button", "part", PART[v]);
    b.dataset.view = v;
    if (v === view) b.setAttribute("aria-current", "page");
    b.addEventListener("click", () => show(v));
    return b;
  })));
}
const PLAT = { yeswehack: "YesWeHack", hackerone: "HackerOne", bugcrowd: "Bugcrowd", intigriti: "Intigriti" };
const plat = (p) => PLAT[p] || p;
const KIND = { "NEW PROGRAM": ["k-new", "New program"], "REOPENED": ["k-reopened", "Reopened"], "NEW SCOPE": ["k-scope", "New scope"], "NOW PAYS": ["k-bounty", "Pays now"] };
for (const [old, now] of [["NYTT PROGRAM", "NEW PROGRAM"], ["ÅTERÖPPNAT", "REOPENED"], ["NYTT SCOPE", "NEW SCOPE"], ["NU MED BOUNTY", "NOW PAYS"]]) KIND[old] = KIND[now];   // alerts saved before the program was in English

const OLD_WORDS = { "har funnits förut, inget försprång": "existed before, so no head start",
  "aktiv": "active", "injicerad": "injected", "blockerad": "blocked", "förälder": "parent", "samma fönster": "same window", "okänd": "unknown" };

async function api(path, post, payload) {
  const opt = post ? { method: "POST", headers: { "X-Shrike": "1" } } : undefined;
  if (payload !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(payload); }
  const r = await fetch(path, opt);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || ("Error " + r.status));
  return body;
}
function toast(msg) { const t = $("toast"); t.textContent = msg; t.hidden = false; clearTimeout(toast.t); toast.t = setTimeout(() => (t.hidden = true), 4200); }
function clock(ts) { return new Date(ts * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }); }
// The time with seconds today, and the date on anything older, so yesterday never looks like today.
function when(ts) {
  const d = new Date(ts * 1000);
  return d.toDateString() === new Date().toDateString() ? d.toLocaleTimeString("en-GB") : d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }) + " " + clock(ts);
}
function day(ts) {
  const d = new Date(ts * 1000), now = new Date();
  if (d.toDateString() === now.toDateString()) return "today " + clock(ts);
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }) + " " + clock(ts);
}
function ago(sec) {
  if (sec < 60) return "just now";
  if (sec < 3600) return Math.round(sec / 60) + " min ago";
  if (sec < 86400) return Math.round(sec / 3600) + " h ago";
  { const n = Math.round(sec / 86400); return n + (n === 1 ? " day ago" : " days ago"); }
}
function safeUrl(u) { return /^https?:\/\//i.test(u || "") ? u : null; }

let over = null;

function drawOverview(o) {
  over = o;
  $("stale").hidden = !o.stale;
  $("version").textContent = o.version;
  const s = o.state;
  $("btn-run").disabled = !!s.running || !s.radar_on || !!s.elsewhere;
  let pulse;
  if (s.elsewhere) pulse = "Another session runs the radar. You see the same list and the same alerts here.";
  else if (!s.radar_on) pulse = "The radar is off in this run. You see what is already saved.";
  else if (s.running) pulse = "Reading the platforms' lists now.";
  else if (s.last_run) {
    const left = Math.max(0, Math.round((s.next_run - o.now) / 60));
    pulse = "Last checked " + clock(s.last_run) + ". Next round " + (left < 1 ? "soon" : "in " + left + " min") + ".";
  } else pulse = "The first round is starting.";
  $("pulse").textContent = pulse;
  const b = $("banner");
  b.hidden = !s.last_error;
  b.textContent = s.last_error ? "The last round was interrupted: " + s.last_error : "";

  const ev = $("events");
  ev.replaceChildren();
  if (!o.events.length) {
    ev.append(el("p", "empty", "No alerts yet. The first round only saves a baseline. After that, new programs and new scope show up here and on your phone."));
  }
  for (const e of o.events) {
    const [cls, label] = KIND[e.kind] || ["", e.kind];
    const li = el("li", cls);
    li.append(el("time", null, day(e.ts)));
    const d = el("div");
    d.append(el("span", "kind", label), el("span", "who", e.name || e.pid));
    const bits = plat(e.platform) + (e.bounty ? ", pays" : ", no bounty");
    d.append(el("span", "what", bits));
    if (e.detail) d.append(el("span", "what" + (cls === "k-scope" ? " target" : ""), OLD_WORDS[e.detail] || e.detail));
    li.append(d);
    li.tabIndex = 0;
    li.addEventListener("click", () => openProgram(e.platform, e.pid));
    li.addEventListener("keydown", (k) => { if (k.key === "Enter") openProgram(e.platform, e.pid); });
    ev.append(li);
  }

  const src = $("sources");
  src.replaceChildren();
  const sel = $("f-platform");
  for (const p of o.platforms) {
    const li = el("li");
    li.append(el("span", "name", plat(p.platform)), el("span", "nums", p.open + " open, " + p.paying + " pay"));
    let how, bad = false;
    if (p.ok && p.source === "api") how = "Read straight from the platform, " + ago(o.now - p.ts) + ".";
    else if (p.ok) how = "Read from the public list, " + ago(o.now - p.ts) + "." + (p.error ? " Reading it directly failed: " + p.error : "");
    else if (p.ts) { how = "Could not be read: " + p.error; bad = true; }
    else how = "Not read yet.";
    li.append(el("span", "how" + (bad ? " bad" : ""), how));
    src.append(li);
    if (![...sel.options].some((x) => x.value === p.platform)) sel.append(new Option(plat(p.platform), p.platform));
  }
  $("notis-state").textContent = (o.ntfy ? "Notices go to your phone through ntfy. " : "No ntfy topic is set, so alerts only show here. Add the topic in config.ini. ") +
    (o.only_bounty ? "Only programs that pay give an alert." : "All programs give an alert, also those without a bounty.");
  $("btn-notis").disabled = !o.ntfy;
}

async function loadPrograms() {
  const q = new URLSearchParams({ q: $("f-q").value.trim(), platform: $("f-platform").value, open: $("f-open").checked ? "1" : "", bounty: $("f-bounty").checked ? "1" : "" });
  const data = await api("/api/programs?" + q);
  const tb = $("programs");
  tb.replaceChildren();
  for (const p of data.rows) {
    const tr = el("tr");
    tr.tabIndex = 0;
    tr.append(el("td", "name", p.name || p.pid), el("td", "plat", plat(p.platform)), el("td", "r", String(p.scopes)), el("td", "when", day(p.first_seen)));
    const td = el("td");
    td.append(el("span", "tag " + (p.bounty ? "pays" : ""), p.bounty ? "Pays" : "No bounty"));
    if (!p.open) td.append(el("span", "tag shut", "Closed"));
    tr.append(td);
    const go = () => openProgram(p.platform, p.pid);
    tr.addEventListener("click", go);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    tb.append(tr);
  }
  $("count").textContent = data.total > data.rows.length ? "showing " + data.rows.length + " of " + data.total : String(data.total);
  const empty = $("programs-empty");
  empty.hidden = data.rows.length > 0;
  empty.textContent = $("f-q").value.trim() ? "No program matches. Try a shorter word, or clear the filters." : over && !over.state.radar_on ? "No programs saved yet, and the radar is off in this run." : "No programs saved yet. Click Check now to fill the list.";
}

let current = null;
async function openProgram(platform, pid) {
  let p;
  try { p = await api("/api/program?" + new URLSearchParams({ platform, pid })); } catch (e) { return toast(e.message); }
  current = p;
  $("d-name").textContent = p.name || p.pid;
  $("d-meta").textContent = plat(p.platform) + ", " + (p.bounty ? "pays" : "no bounty") + ", " + (p.open ? "open" : "closed") + ". First seen " + day(p.first_seen) + ".";
  const link = $("d-link"), u = safeUrl(p.url);
  link.hidden = !u;
  if (u) link.href = u; else link.removeAttribute("href");
  const ul = $("d-scopes");
  ul.replaceChildren();
  if (!p.scopes.length) ul.append(el("p", "empty", p.scopes_checked ? "The program has no scope entries on the platform." : "The scope is not read yet. It is fetched in a coming round."));
  for (const s of p.scopes) { const li = el("li"); li.append(el("span", "t", s.target), el("span", "ty", s.type)); ul.append(li); }
  $("drawer").hidden = false;
  $("d-close").focus();
}
function closeDrawer() { $("drawer").hidden = true; current = null; }

let currentView = "radar";
function show(view) {
  currentView = view;
  const entry = entryOf(view);
  for (const b of document.querySelectorAll(".tool")) {
    if (entry && b.dataset.view === entry.views[0]) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  }
  for (const id of VIEWS) $("view-" + id).hidden = id !== view;
  drawParts(view);
  closeDrawer();
  if (location.hash.slice(1).split("/")[0] !== view) history.replaceState(null, "", "#" + view);
  document.dispatchEvent(new CustomEvent("shrike:view", { detail: view }));
}

async function tick() {
  try { drawOverview(await api("/api/overview")); }
  catch (e) { $("pulse").textContent = "Lost contact with Shrike. Is the window where you started it closed?"; }
}

drawRail();
$("btn-run").addEventListener("click", async () => { try { await api("/api/run", true); toast("The round has started."); setTimeout(tick, 400); } catch (e) { toast(e.message); } });
$("btn-notis").addEventListener("click", async () => { try { await api("/api/test-notis", true); toast("Test notice sent."); } catch (e) { toast(e.message); } });
$("d-close").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
$("d-copy").addEventListener("click", async () => {
  if (!current) return;
  try { await navigator.clipboard.writeText(current.scopes.map((s) => s.target).join("\n")); toast(current.scopes.length + " targets copied."); }
  catch (e) { toast("Could not copy. Select the list and copy it by hand."); }
});
$("d-activate").addEventListener("click", async () => {
  if (!current) return;
  try {
    await api("/api/scope/activate?" + new URLSearchParams({ platform: current.platform, pid: current.pid }), true);
    toast("Program chosen, and traffic is paused. Read its rules and confirm them here.");
    show("scope");
  } catch (e) { toast(e.message); }
});
$("d-export").addEventListener("click", async () => {
  if (!current) return;
  try { const r = await api("/api/export?" + new URLSearchParams({ platform: current.platform, pid: current.pid }), true); toast("Scope file saved: " + r.path); }
  catch (e) { toast(e.message); }
});
let deb;
for (const id of ["f-q", "f-platform", "f-open", "f-bounty"]) $(id).addEventListener("input", () => { clearTimeout(deb); deb = setTimeout(() => loadPrograms().catch((e) => toast(e.message)), 180); });

window.addEventListener("hashchange", () => {   // typing or pasting a #view address switches view too
  const v = location.hash.slice(1).split("/")[0];
  if (v !== currentView && VIEWS.includes(v)) show(v);
});
const startView = location.hash.slice(1).split("/")[0];
show(VIEWS.includes(startView) ? startView : "radar");
tick().then(() => loadPrograms().catch(() => {}));
setInterval(tick, 5000);
setInterval(() => { if ($("drawer").hidden) loadPrograms().catch(() => {}); }, 30000);

// ---- the background job
let bg = null;
function drawBackground(d) {
  bg = d;
  $("bg-switch").hidden = !d.can;
  $("bg-switch").textContent = d.on ? "Stop running in the background" : "Run in the background";
  $("bg-state").textContent = !d.can ? "Alerts come while Shrike is open." : d.on ? "The radar and the code watching go on when Shrike is closed." + (d.last.at ? " Last round " + clock(d.last.at) + "." : "") : "Alerts only come while Shrike is open. Run in the background keeps them coming when it is closed.";
}
$("bg-switch").addEventListener("click", async () => {
  $("bg-switch").disabled = true;
  try { drawBackground(await api("/api/background", true, { on: !bg.on })); toast(bg.on ? "On. Windows starts it every five minutes." : "Off."); } catch (e) { toast(e.message); }
  $("bg-switch").disabled = false;
});
api("/api/background").then(drawBackground).catch(() => {});
