// Proxy view. Everything captured is untrusted text: written with textContent only.
"use strict";
(() => {
  let rows = [], searchedTo = 0, selected = null, timer = null, whoKey = null, hostsKey = "", cur = null, mode = "pretty", program = "";
  const STATIC = /^(image\/|font\/|text\/css|application\/font|application\/vnd\.ms-fontobject)/;
  const TOOL = { "proxy-edited": ["edit", "edited"], "proxy-original": ["", "original"], "response-edited": ["edit", "response edited"], "proxy-rule": ["edit", "rule"],
                 "proxy-dropped": ["", "dropped"], "proxy-blocked": ["", "blocked"], proxy: ["", ""], repeater: ["by", "Repeater"], "parallel": ["by", "Parallel"], "parallel-h2": ["by", "Parallel h2"], h2raw: ["by", "Raw HTTP/2"], rawsend: ["by", "Raw"], session: ["by", "Session"], "ws-repeater": ["by", "WebSocket"], abtest: ["by", "A/B test"], fuzzer: ["by", "Fuzzer"], chatt: ["by", "Assistant"] };
  const whoText = (w) => w || "", whoValue = (t) => (t.trim().toLowerCase() === "no login" ? "no login" : t);
  const kind = (m) => (m || "").replace(/^.*\//, "").replace(/^x-/, "").replace(/\+.*$/, "").replace("javascript", "js");
  const shown = () => ($("pf-nostatic").checked ? rows.filter((f) => !STATIC.test(f.mime || "")) : rows);
  const ms = (s) => (s == null ? "" : String(Math.round(s * 1000)));
  const size = (n) => (n == null || n < 0 ? "" : n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " kB" : (n / 1048576).toFixed(1) + " MB");
  const filters = () => ({ q: $("pf-q").value.trim(), deep: $("pf-deep").checked ? "1" : "", host: $("pf-host").value, method: $("pf-method").value, status: $("pf-status").value,
    who: $("pf-who").value, tool: $("pf-tool").value, since: $("pf-time").value ? String(Date.now() / 1000 - Number($("pf-time").value)) : "", program: $("pf-program").checked ? program : "" });

  function rowEl(f) {
    const tr = el("tr");
    tr.tabIndex = 0;
    tr.dataset.id = f.id;
    if (selected === f.id) tr.className = "sel";
    const st = f.error && !f.status ? el("td", "serr", "failed") : el("td", "s" + String(f.status || "").charAt(0), f.status == null ? "" : String(f.status));
    tr.append(el("td", "dim", String(f.id)), el("td", "dim", when(f.ts)), el("td", "m", f.method),
      el("td", "host", f.host + (f.port && f.port !== 443 && f.port !== 80 ? ":" + f.port : "")), el("td", "path", f.path), st,
      el("td", "r dim", size(f.resp_len)), el("td", "dim", kind(f.mime) + (f.ws_count ? " ws " + f.ws_count : "")), el("td", "r dim", ms(f.duration)), el("td", "who dim", whoText(f.who)));
    const [cls, label] = TOOL[f.tool] || ["by", f.tool || ""], td = el("td");
    if (label) td.append(el("span", "ftag " + cls, label));
    tr.append(td);
    tr.title = f.scheme + "://" + f.host + f.path;
    const go = () => open(f.id);
    tr.addEventListener("click", go);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    return tr;
  }

  function draw() {
    const list = shown();
    $("p-flows").replaceChildren(...list.map(rowEl));
    $("pf-shown").textContent = list.length + (list.length < rows.length ? " of " + rows.length : "") + (list.length === 1 ? " request" : " requests") + (searchedTo || rows.length >= 200 ? " loaded" : "");
    const e = $("p-empty"), f = filters();
    e.hidden = list.length > 0;
    e.textContent = f.q || f.host || f.method || f.status || f.who || f.tool || f.since || rows.length ? "Nothing moves here. Choose All to see every request." :
      "No requests yet. Open the test browser and visit a target, and every request shows up here.";
    $("p-older").hidden = !searchedTo && (rows.length < 200 || rows.length % 200 !== 0);
    $("p-older").textContent = searchedTo ? "Search further back from request " + searchedTo : "Show older";
    if (searchedTo) { e.hidden = false; e.textContent = "The search got back to request " + searchedTo + " in 20 seconds" + (list.length ? "." : " without a match.") + " Choose a host to search faster."; }
  }

  let top = 0, asking = 0, waiting = false;
  async function load() {
    const mine = ++asking;
    waiting = true;
    try {
      const data = await api("/api/proxy/flows?" + new URLSearchParams(filters()));
      if (mine !== asking) return;               // the filters were changed while this search ran
      rows = data.rows; searchedTo = data.searched_to || 0; top = data.top || 0;
      draw();
    } finally { if (mine === asking) waiting = false; }
  }
  async function newer() {                       // only what has come since the last look, never the whole search again
    if (waiting) return;
    if (!top) return load();
    const mine = ++asking;
    waiting = true;
    try {
      const data = await api("/api/proxy/flows?" + new URLSearchParams({ ...filters(), after: top }));
      if (mine !== asking) return;
      top = data.top || top;
      if (data.rows.length) { rows = data.rows.concat(rows); draw(); }
    } finally { if (mine === asking) waiting = false; }
  }
  async function older() {
    const data = await api("/api/proxy/flows?" + new URLSearchParams({ ...filters(), before: searchedTo || rows[rows.length - 1].id }));
    rows = rows.concat(data.rows); searchedTo = data.searched_to || 0;
    draw();
    if (!data.rows.length && !searchedTo) $("p-older").hidden = true;
  }

  function http(pre, first, headers, body) {
    pre.replaceChildren(el("span", "first", first + "\n"));
    for (const [k, v] of headers) pre.append(el("span", "hn", k), document.createTextNode(": " + v + "\n"));
    pre.append(document.createTextNode("\n"));
    if (body.skipped) pre.append(el("span", "meta", "The content was not saved. Responses over 5 MB pass straight through" + (body.len > 0 ? " (" + size(body.len) + ")." : ".")));
    else if (body.binary) pre.append(el("span", "meta", "Binary content, " + size(body.len) + ". Not shown as text."));
    else if (body.text) {
      pre.append(document.createTextNode(body.text));
      if (body.cut) pre.append(el("span", "meta", "\n\nShowing the start of " + size(body.len) + "."));
    }
  }

  // -- the response pane: formatted / raw / headers, with search ------------------------------
  function jsonTokens(pre, text) {
    // Colours a pretty-printed JSON text. Everything is written as text nodes, never as HTML.
    const re = /("(?:[^"\\]|\\.)*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    let at = 0, m;
    while ((m = re.exec(text))) {
      if (m.index > at) pre.append(document.createTextNode(text.slice(at, m.index)));
      if (m[1]) { pre.append(el("span", m[2] ? "jk" : "js", m[1])); if (m[2]) pre.append(document.createTextNode(m[2])); }
      else pre.append(el("span", "jn", m[0]));
      at = re.lastIndex;
    }
    if (at < text.length) pre.append(document.createTextNode(text.slice(at)));
  }
  function pretty(f) {
    const b = f.resp_body;
    if (!b || !b.text || b.cut) return null;
    const t = b.text.trim();
    if (!(/json/.test(f.mime || "") || /^[\[{]/.test(t))) return null;
    try { return JSON.stringify(JSON.parse(t), null, 2); } catch (e) { return null; }
  }
  function find() {
    const pre = $("p-resp"), needle = $("p-find").value, out = $("p-find-n");
    for (const h of [...pre.querySelectorAll("span.hit")]) h.replaceWith(document.createTextNode(h.textContent));
    pre.normalize();
    out.textContent = "";
    if (!needle) return;
    const low = needle.toLowerCase(), walker = document.createTreeWalker(pre, NodeFilter.SHOW_TEXT), nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    let n = 0, first = null;
    for (const node of nodes) {
      const text = node.nodeValue, lt = text.toLowerCase();
      let i = lt.indexOf(low), at = 0;
      if (i < 0) continue;
      const frag = document.createDocumentFragment();
      while (i >= 0 && n < 2000) {
        frag.append(document.createTextNode(text.slice(at, i)));
        const hit = el("span", "hit", text.slice(i, i + needle.length));
        if (!first) first = hit;
        frag.append(hit);
        n++; at = i + needle.length; i = lt.indexOf(low, at);
      }
      frag.append(document.createTextNode(text.slice(at)));
      node.replaceWith(frag);
    }
    out.textContent = n ? n + (n === 1 ? " match" : " matches") : "no match";
    if (first) first.scrollIntoView({ block: "nearest" });
  }
  function drawResp() {
    const f = cur, pre = $("p-resp");
    if (!f) return;
    if (f.status == null) { pre.replaceChildren(el("span", "meta", f.error ? "No response: " + f.error : "No response yet.")); return; }
    const first = (f.http_version || "") + " " + f.status;
    if (mode === "headers") http(pre, first, f.resp_headers, { text: "" });
    else if (mode === "pretty") {
      const p = pretty(f);
      if (p == null) http(pre, first, f.resp_headers, f.resp_body);
      else { pre.replaceChildren(); jsonTokens(pre, p); }
    } else http(pre, first, f.resp_headers, f.resp_body);
    find();
  }
  for (const b of document.querySelectorAll("[data-pmode]")) b.addEventListener("click", () => {
    mode = b.dataset.pmode;
    for (const x of document.querySelectorAll("[data-pmode]")) x.setAttribute("aria-pressed", String(x === b));
    drawResp();
  });
  $("p-find").addEventListener("input", find);

  function curl(f) {
    const q = (v) => "'" + String(v).replace(/'/g, "'\\''") + "'";
    const port = f.port && f.port !== 443 && f.port !== 80 ? ":" + f.port : "";
    const parts = ["curl -X " + f.method + " " + q(f.scheme + "://" + f.host + port + f.path)];
    for (const [k, v] of f.req_headers) if (!k.startsWith(":") && !/^(content-length|host)$/i.test(k)) parts.push("-H " + q(k + ": " + v));
    if (f.req_body && f.req_body.text) parts.push("--data-raw " + q(f.req_body.text));
    return parts.join(" \\\n  ");
  }
  $("p-to-curl").addEventListener("click", async () => {
    if (!cur) return;
    if (cur.req_body && (cur.req_body.binary || cur.req_body.cut)) return toast("The request content is binary or too large for a curl command.");
    try { await navigator.clipboard.writeText(curl(cur)); toast("Copied as cURL. It contains the request's cookies and keys, so do not paste it into a report."); }
    catch (e) { toast("Could not copy."); }
  });

  // -- tabs: history, stop and edit, rewrite rules ---------------------------------------------
  async function outside() {
    let data;
    try { data = await api("/api/proxy/outside"); } catch (e) { return; }   // an older start has no such list yet
    const tb = $("po-rows");
    tb.replaceChildren();
    for (const r of data.rows) {
      const tr = el("tr");
      tr.append(el("td", "dim", when(r.ts)), el("td", "m", r.method), el("td", "host", r.host), el("td", "path", r.path),
        el("td", "r s" + String(r.status || "").charAt(0), r.status == null ? "" : String(r.status)));
      tb.append(tr);
    }
    $("po-count").textContent = data.rows.length ? String(data.rows.length) : "";
    $("po-empty").hidden = data.rows.length > 0;
  }
  function tab(name) {
    if (name === "out") outside();
    $("view-proxy").dataset.tab = name;
    for (const b of document.querySelectorAll("[data-ptab]")) b.setAttribute("aria-selected", String(b.dataset.ptab === name));
  }
  for (const b of document.querySelectorAll("[data-ptab]")) b.addEventListener("click", () => tab(b.dataset.ptab));
  const mirror = (from, to, hot) => {
    const sync = () => { const t = $(from).textContent.trim(); $(to).textContent = t; $(to).classList.toggle("hot", hot && /[1-9]/.test(t)); };
    new MutationObserver(sync).observe($(from), { childList: true, characterData: true, subtree: true });
    sync();
  };
  mirror("ic-count", "pt-icpt-n", true);
  mirror("ru-count", "pt-rules-n", false);

  window.shrikeHttp = http;
  window.shrikeSize = size;
  $("p-to-rep").addEventListener("click", async () => {
    if (!selected) return;
    try {
      const item = await api("/api/repeater/from-flow?id=" + selected, true);
      history.replaceState(null, "", "#repeater/" + item.id);
      show("repeater");
    } catch (e) { toast(e.message); }
  });

  $("p-to-ws").addEventListener("click", async () => {
    if (!selected) return;
    try {
      const page = await api("/api/workspace");
      await api("/api/workspace/item", true, { program: page.current, kind: "saved", text: "", flow_id: selected });
      toast("Request " + selected + " is saved in the workspace" + (page.name && page.current ? " for " + page.name : "") + ".");
    } catch (e) { toast(e.message); }
  });
  $("p-to-fuzz").addEventListener("click", () => {
    if (!selected) return;
    history.replaceState(null, "", "#fuzzer/" + selected);
    show("fuzzer");
  });
  $("p-to-ab").addEventListener("click", () => {
    if (!selected) return;
    history.replaceState(null, "", "#accounts/" + selected);
    show("accounts");
  });

  async function open(id) {
    let f;
    try { f = await api("/api/proxy/flow?id=" + id); } catch (e) { return toast(e.message); }
    selected = id;
    history.replaceState(null, "", "#proxy/" + id);
    for (const tr of $("p-flows").children) tr.classList.toggle("sel", Number(tr.dataset.id) === id);
    $("p-req-title").textContent = "Request " + id;
    http($("p-req"), f.method + " " + f.path + " " + (f.http_version || ""), f.req_headers, f.req_body);
    cur = f;
    $("p-who").value = whoText(f.who); $("p-note").value = f.note || "";
    drawResp();
    $("p-resp-title").textContent = "Response" + (f.status != null ? " " + f.status : "") + (f.duration != null ? ", " + ms(f.duration) + " ms" : "");
    const ws = $("p-ws-list");
    ws.replaceChildren();
    for (const m of f.ws) {
      const li = el("li", m.from_client ? "out" : "in");
      li.append(el("span", "dir", m.from_client ? "sent" : "received"), el("span", null, m.binary ? "Binary, " + size(m.len) : m.text));
      ws.append(li);
    }
    $("p-ws").hidden = !f.ws.length;
    $("p-detail").hidden = false;
    const row = $("p-flows").querySelector("tr.sel");
    if (row) row.scrollIntoView({ block: "nearest" });
  }

  async function status() {
    let s;
    try { s = await api("/api/proxy/status"); }
    catch (e) {
      $("p-pulse").textContent = "The proxy is not answering.";
      const b = $("p-banner");
      b.hidden = false;
      b.textContent = "The Shrike that answers is an older start without a proxy. Close every Shrike window and start it once.";
      $("p-browser").disabled = true;
      return;
    }
    // Only what the strip and the status line do not already say.
    const pulse = !s.on ? "The proxy is switched off in this start." : s.paused ? "" : s.listening && s.scoped && !s.marker ? "No User-Agent marker is set. Some programs require one: see Scope and rules." : "";
    $("p-pulse").textContent = pulse; $("p-pulse").hidden = !pulse;
    $("p-count").textContent = String(s.count);
    const b = $("p-banner");
    b.hidden = !(s.error || s.warning);
    b.textContent = s.error || s.warning || "";
    $("p-browser").disabled = !s.listening || !s.browser;
    const ps = $("p-profile");
    for (const name of s.profiles || []) if (![...ps.options].some((o) => o.value === name)) ps.insertBefore(new Option("Account " + name, name), ps.lastElementChild);
    $("p-browser").title = s.browser ? "" : "Found neither Chrome nor Edge. Give the path in config.ini.";
    program = s.program || "";
    const wk = (s.senders || []).join("|");
    if (wk !== whoKey) {
      whoKey = wk;
      const sel = $("pf-who"), keep = sel.value;
      sel.replaceChildren(new Option("All accounts", ""), new Option("unknown", "-"), ...(s.senders || []).map((w) => new Option(whoText(w), w)));
      sel.value = keep;
      $("p-who-list").replaceChildren(...(s.senders || []).map((w) => new Option(whoText(w))));
    }
    const key = s.hosts.join("|");
    if (key !== hostsKey) {
      hostsKey = key;
      const sel = $("pf-host"), keep = sel.value;
      sel.replaceChildren(new Option("All hosts", ""), ...s.hosts.map((h) => new Option(h, h)));
      sel.value = keep;
    }
  }

  $("p-profile").addEventListener("change", () => {
    const sel = $("p-profile");
    if (sel.value !== "__new") return;
    const name = ((window.prompt ? window.prompt("Account name (letters, digits, - and _):") : "") || "").trim();
    if (!name) { sel.value = ""; return; }
    if (![...sel.options].some((o) => o.value === name)) sel.insertBefore(new Option("Account " + name, name), sel.lastElementChild);
    sel.value = name;
  });
  $("p-browser").addEventListener("click", async () => {
    const profile = $("p-profile").value === "__new" ? "" : $("p-profile").value;
    try {
      await api("/api/proxy/browser", true, { profile });
      toast((profile ? "The test browser for account " + profile : "The test browser") + " is opening. Everything you do there is saved here.");
    } catch (e) { toast(e.message); }
  });
  $("p-older").addEventListener("click", () => older().catch((e) => toast(e.message)));
  let deb;
  // The chips are shortcuts for the menus under More filters, so both always show the same thing.
  const EXTRA = ["pf-deep", "pf-host", "pf-method", "pf-status", "pf-who", "pf-tool", "pf-time", "pf-program"];
  const on = (id) => ($(id).type === "checkbox" ? $(id).checked : !!$(id).value);
  function chips() {
    const write = $("pf-method").value === "@write", err = $("pf-status").value === "errors", used = EXTRA.filter(on).length - write - err;
    $("pf-write").setAttribute("aria-pressed", String(write));
    $("pf-err").setAttribute("aria-pressed", String(err));
    $("pf-all").setAttribute("aria-pressed", String(!write && !err && !used && !$("pf-q").value.trim() && !$("pf-nostatic").checked));
    $("pf-more").textContent = "More filters" + (used ? " (" + used + ")" : "");
  }
  const refilter = () => { chips(); load().catch((e) => toast(e.message)); };
  const flip = (id, value) => { $(id).value = $(id).value === value ? "" : value; refilter(); };
  $("pf-write").addEventListener("click", () => flip("pf-method", "@write"));
  $("pf-err").addEventListener("click", () => flip("pf-status", "errors"));
  $("pf-all").addEventListener("click", () => {
    for (const id of [...EXTRA, "pf-q", "pf-nostatic"]) if ($(id).type === "checkbox") $(id).checked = false; else $(id).value = "";
    refilter();
  });
  $("pf-more").addEventListener("click", () => { const box = $("pf-extra"); box.hidden = !box.hidden; $("pf-more").setAttribute("aria-expanded", String(!box.hidden)); });
  $("p-clean").addEventListener("click", () => show("clean"));
  $("p-close").addEventListener("click", () => {
    selected = null; cur = null; $("p-detail").hidden = true;
    history.replaceState(null, "", "#proxy");
    for (const tr of $("p-flows").children) tr.classList.remove("sel");
  });
  $("pf-nostatic").addEventListener("input", () => { chips(); draw(); });
  for (const [id, key] of [["p-who", "who"], ["p-note", "note"]]) $(id).addEventListener("change", async () => {
    if (!cur) return;
    try {
      const f = await api("/api/proxy/label", true, { id: cur.id, [key]: key === "who" ? whoValue($(id).value) : $(id).value });
      const row = rows.find((x) => x.id === f.id);
      if (row) { row.who = f.who; row.note = f.note; draw(); }
      cur.who = f.who; cur.note = f.note;
    } catch (e) { toast(e.message); }
  });
  for (const id of ["pf-q", "pf-deep", "pf-host", "pf-method", "pf-status", "pf-who", "pf-tool", "pf-time", "pf-program"]) $(id).addEventListener("input", () => { chips(); clearTimeout(deb); deb = setTimeout(() => load().catch((e) => toast(e.message)), 200); });

  function enter(view) {
    clearInterval(timer);
    if (view !== "proxy") return;
    const deep = Number(location.hash.split("/")[1]);
    if (deep) tab("hist");
    status(); load().then(() => { if (deep) open(deep); }).catch(() => {});
    timer = setInterval(() => { status(); newer().catch(() => {}); }, 2000);
  }
  document.addEventListener("shrike:view", (e) => enter(e.detail));
  enter(currentView);  // the first view is chosen before this file loads
})();
