// Target map, passive checks, recon help, and decode/compare. These views only read what is stored.
"use strict";
(() => {
  const openFlow = (id) => { history.replaceState(null, "", "#proxy/" + id); show("proxy"); };
  async function fillHosts(sel, all) {
    const data = await api("/api/map/hosts"), keep = sel.value;
    sel.replaceChildren(...(all ? [new Option("All hosts", "")] : []), ...data.hosts.map((h) => new Option(h.host + " (" + h.requests + ")", h.host)));
    if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;
    return data.hosts.length;
  }
  const clickable = (node, fn) => { node.tabIndex = 0; node.addEventListener("click", fn); node.addEventListener("keydown", (e) => { if (e.key === "Enter") fn(); }); };

  // ---- target map
  let mapRows = [];
  function drawMap() {
    const q = $("m-q").value.trim().toLowerCase(), tb = $("m-rows");
    const list = mapRows.filter((e) => !q || e.path.toLowerCase().includes(q));
    tb.replaceChildren();
    for (const e of list.slice(0, 1500)) {
      const tr = el("tr");
      const st = el("td");
      for (const s of e.statuses) st.append(el("span", "s" + String(s).charAt(0), s + " "));
      tr.append(el("td", "path", e.path), el("td", "m", e.methods.join(" ")), st, el("td", "small", e.params.join(", ")), el("td", "small", e.body_keys.join(", ")), el("td", "r", String(e.count)));
      clickable(tr, () => openFlow(e.last));
      tb.append(tr);
    }
    $("m-empty").hidden = mapRows.length > 0;
    $("m-pulse").textContent = mapRows.length ? list.length + (list.length === 1 ? " address" : " addresses") + (q ? " match" : "") + " on " + $("m-host").value + "." : "Every address each host has shown in the history.";
  }
  async function loadMap() {
    if (!$("m-host").value) { mapRows = []; return drawMap(); }
    mapRows = (await api("/api/map?host=" + encodeURIComponent($("m-host").value))).endpoints;
    drawMap();
  }
  $("m-host").addEventListener("input", () => loadMap().catch((e) => toast(e.message)));
  $("m-q").addEventListener("input", drawMap);

  // ---- passive checks
  async function loadPassive() {
    const data = await api("/api/passive?" + new URLSearchParams({ host: $("pa-host").value, all: $("pa-all").checked ? "1" : "" })), tb = $("pa-rows");
    tb.replaceChildren();
    for (const r of data.rows) {
      const tr = el("tr");
      tr.append(el("td", "lv lv-" + r.level, r.level), el("td", null, r.rule), el("td", "small", r.host), el("td", "path", r.place), el("td", "small", r.detail));
      clickable(tr, () => openFlow(r.flow_id));
      tb.append(tr);
    }
    $("pa-empty").hidden = data.rows.length > 0;
    $("pa-pulse").textContent = data.rows.length + " observations. " + (data.unread ? data.unread + " requests are waiting to be read." : "All saved traffic has been read.") + " Nothing is sent.";
  }
  $("pa-all").addEventListener("input", () => loadPassive().catch((e) => toast(e.message)));
  $("pa-host").addEventListener("input", () => loadPassive().catch((e) => toast(e.message)));
  $("pa-scan").addEventListener("click", async () => {
    const b = $("pa-scan");
    b.disabled = true;
    try {
      let total = 0, fresh = 0, r;
      do { r = await api("/api/passive/scan", true); total += r.read; fresh += r.new; $("pa-pulse").textContent = "Reading, " + total + " requests so far."; } while (r.left && r.read);
      toast(total + " requests read, " + fresh + " new observations.");
      await loadPassive();
    } catch (e) { toast(e.message); }
    b.disabled = false;
  });
  $("pa-reset").addEventListener("click", async () => {
    try { await api("/api/passive/reset", true); await loadPassive(); toast("The list is empty. Read the traffic again to fill it."); } catch (e) { toast(e.message); }
  });

  // ---- recon help
  let rec = null;
  function drawRecon() {
    if (!rec) return;
    const only = $("rc-new").checked, paths = rec.paths.filter((p) => !only || !p.seen), ul = $("rc-paths");
    ul.replaceChildren();
    for (const p of paths.slice(0, 1500)) {
      const li = el("li", p.seen ? "seen" : null);
      li.append(el("span", null, p.path), el("span", "sub", p.seen ? "visited" : "not visited"));
      li.title = "Open the file that mentions it";
      clickable(li, () => openFlow(p.source));
      ul.append(li);
    }
    if (!paths.length) ul.append(el("li", "seen", rec.read ? "No paths found that you have not visited." : "No JavaScript, HTML or JSON is saved for this host."));
    $("rc-pcount").textContent = paths.length + " of " + rec.paths.length;
    const hl = $("rc-hosts");
    hl.replaceChildren();
    for (const x of rec.hosts) {
      const li = el("li", x.in_scope ? "in" : null);
      li.append(el("span", null, x.host), el("span", "sub", x.known ? "this host" : x.in_scope ? "in scope" : "out of scope"));
      clickable(li, () => openFlow(x.source));
      hl.append(li);
    }
    $("rc-hcount").textContent = String(rec.hosts.length);
    $("rc-params").replaceChildren(...rec.params.map((x) => el("span", null, x.name)));
    $("rc-acount").textContent = String(rec.params.length);
    $("rc-pulse").textContent = "Read " + rec.read + " saved files from " + $("rc-host").value + ". Nothing was sent.";
  }
  $("rc-go").addEventListener("click", async () => {
    if (!$("rc-host").value) return toast("The history is empty.");
    const b = $("rc-go");
    b.disabled = true;
    try { rec = await api("/api/recon?host=" + encodeURIComponent($("rc-host").value)); drawRecon(); } catch (e) { toast(e.message); }
    b.disabled = false;
  });
  $("rc-new").addEventListener("input", drawRecon);
  $("rc-copy").addEventListener("click", async () => {
    if (!rec) return;
    const only = $("rc-new").checked, text = rec.paths.filter((p) => !only || !p.seen).map((p) => p.path).join("\n");
    try { await navigator.clipboard.writeText(text); toast("The list is copied."); } catch (e) { toast("Could not copy."); }
  });

  // ---- decode and compare (all in this window)
  const utf8 = (bytes) => new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  const toBytes = (bin) => Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
  const fromBytes = (bytes) => { let s = ""; for (const b of bytes) s += String.fromCharCode(b); return s; };
  const b64dec = (s) => utf8(toBytes(atob(s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "").replace(/^(.*)$/, (m) => m + "===".slice((m.length + 3) % 4)))));
  const CODEC = {
    url: [(s) => decodeURIComponent(s.replace(/\+/g, "%20")), (s) => encodeURIComponent(s)],
    b64: [b64dec, (s) => btoa(fromBytes(new TextEncoder().encode(s)))],
    b64url: [b64dec, (s) => btoa(fromBytes(new TextEncoder().encode(s))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")],
    hex: [(s) => { const h = s.replace(/^0x/i, "").replace(/[\s:]/g, ""); if (!/^([0-9a-f]{2})*$/i.test(h)) throw new Error("x"); return utf8(Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16))); },
          (s) => [...new TextEncoder().encode(s)].map((b) => b.toString(16).padStart(2, "0")).join("")],
    html: [(s) => { const d = new DOMParser().parseFromString("<!doctype html><body>" + s.replace(/</g, "&lt;"), "text/html"); return d.body.textContent; },
           (s) => s.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]))],
    jwt: [(s) => {
      const parts = s.trim().split(".");
      if (parts.length < 2) throw new Error("x");
      const show = (p) => JSON.stringify(JSON.parse(b64dec(p)), null, 2);
      return "Header:\n" + show(parts[0]) + "\n\nContent:\n" + show(parts[1]) + "\n\nThe signature is not checked here.";
    }, null],
  };
  function run(dir) {
    const kind = $("c-kind").value, fn = CODEC[kind][dir], st = $("c-state");
    st.className = "note";
    if (!fn) { st.textContent = "A JWT can only be read here, not made."; return; }
    try { $("c-out").value = fn($("c-in").value); st.textContent = ""; }
    catch (e) { st.className = "note bad"; st.textContent = "The text cannot be " + (dir ? "encoded" : "decoded") + " as " + $("c-kind").selectedOptions[0].textContent + "."; }
  }
  $("c-dec").addEventListener("click", () => run(0));
  $("c-enc").addEventListener("click", () => run(1));
  $("c-swap").addEventListener("click", () => { $("c-in").value = $("c-out").value; $("c-out").value = ""; });
  $("c-diff").addEventListener("click", async () => {
    let d;
    try { d = await api("/api/codec/diff", true, { a: $("c-a").value, b: $("c-b").value }); } catch (e) { return toast(e.message); }
    const pre = $("c-diff-out"), title = $("c-diff-title");
    pre.replaceChildren();
    title.hidden = false;
    title.textContent = d.same ? "The texts are identical" : "Difference";
    for (const line of d.lines) pre.append(el("span", line.startsWith("@@") ? "hunk" : line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : null, line + "\n"));
  });

  async function enter(v) {
    try {
      if (v === "map") { await fillHosts($("m-host")); await loadMap(); }
      if (v === "passive") { await fillHosts($("pa-host"), true); await loadPassive(); }
      if (v === "recon") { await fillHosts($("rc-host")); }
    } catch (e) { toast(e.message); }
  }
  document.addEventListener("shrike:view", (e) => enter(e.detail));
  enter(currentView);
})();
