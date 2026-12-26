// PoC server view. Logged data comes from pages the target may influence: text only.
"use strict";
(() => {
  let data = null, timer = null, last = 0;
  const FIELDS = {
    "opener.html": [["target", "Target URL", "https://..."], ["path", "Window to send to", "w  or  w.frames[0]"], ["to", "targetOrigin", "*"], ["msg", "Message (JSON or text)", "", true]],
    "frame.html": [["target", "Target URL", "https://..."], ["path", "Window to send to", "f  or  f.frames[0]"], ["to", "targetOrigin", "*"], ["msg", "Message (JSON or text)", "", true]],
    "catch.html": [],
    "csrf.html": [["action", "Action URL", "https://..."], ["method", "Method", ["POST", "GET"]], ["enctype", "Encoding", ["application/x-www-form-urlencoded", "multipart/form-data", "text/plain"]], ["fields", "Fields (name=value, one per line)", "", true], ["auto", "When the page opens", [["Wait for my click", ""], ["Send the form at once", "1"]]]],
  };
  function drawFields() {
    const box = $("pc-fields"), tpl = $("pc-tpl").value;
    box.replaceChildren();
    for (const [k, label, ph, big] of FIELDS[tpl] || []) {
      const l = el("label", "field", label), inp = el(Array.isArray(ph) ? "select" : big ? "textarea" : "input");
      inp.id = "pcf-" + k;
      if (Array.isArray(ph)) inp.append(...ph.map((o) => (Array.isArray(o) ? new Option(o[0], o[1]) : new Option(o, o))));
      else { inp.placeholder = ph; inp.spellcheck = false; if (big) inp.rows = 4; else inp.type = "text"; }
      inp.addEventListener("input", buildUrl);
      l.append(inp); box.append(l);
    }
    buildUrl();
  }
  function buildUrl() {
    const tpl = $("pc-tpl").value, base = $("pc-origin").value, p = new URLSearchParams();
    for (const [k] of FIELDS[tpl] || []) {
      let v = ($("pcf-" + k) || {}).value || "";
      if (k === "fields") v = v.split("\n").filter((x) => x.includes("=")).map(encodeURIComponent).join("&");
      if (v) p.set(k, v);
    }
    const path = FIELDS[tpl] ? "/" + tpl : "/u/" + tpl;
    $("pc-url").value = base + path + (p.toString() ? "?" + p : "");
  }
  function drawLog() {
    const tb = $("pc-log");
    tb.replaceChildren();
    for (const r of data.log) {
      const tr = el("tr");
      tr.append(el("td", "small", when(r.ts)), el("td", "small", r.origin), el("td", "path", r.page), el("td", "small", r.kind), el("td", "path", (r.data || "").slice(0, 600)));
      tb.append(tr);
    }
    $("pc-empty").hidden = data.log.length > 0;
    $("pc-lcount").textContent = String(data.log.length);
  }
  function drawFiles() {
    const ul = $("pc-files");
    ul.replaceChildren();
    for (const f of data.files) {
      const li = el("li", f === $("pc-name").value ? "in" : null);
      li.append(el("span", null, f), el("span", "sub", "/u/" + f));
      li.addEventListener("click", () => loadFile(f));
      ul.append(li);
    }
    if (!data.files.length) ul.append(el("li", "seen", "No files of your own yet."));
    $("pc-fcount").textContent = String(data.files.length);
  }
  function drawPicker() {
    const sel = $("pc-tpl"), keep = sel.value;
    sel.replaceChildren(...Object.entries(data.templates).map(([k, v]) => new Option(v, k)), ...data.files.filter((f) => f.endsWith(".html")).map((f) => new Option("Yours: " + f, f)));
    if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;
    const os = $("pc-origin"), ko = os.value;
    os.replaceChildren(...data.bases.map((b) => new Option(b, b)));
    if ([...os.options].some((o) => o.value === ko)) os.value = ko;
    if (keep !== sel.value || !$("pc-fields").childElementCount) drawFields(); else buildUrl();
  }
  async function load(full) {
    const d = await api("/api/poc");
    const first = !data;
    data = d;
    $("pc-pulse").textContent = d.state.on ? "Running on " + d.bases.join(" and ") + "." : (d.state.error || "The PoC server is not running.");
    drawLog(); drawFiles();
    if (first || full) drawPicker();
  }
  const run = (full) => load(full).catch((e) => toast(e.message));
  async function loadFile(name) {
    try { const r = await api("/api/poc/file?name=" + encodeURIComponent(name)); $("pc-name").value = r.name; $("pc-text").value = r.text; drawFiles(); } catch (e) { toast(e.message); }
  }
  async function openUrl(url) { try { await api("/api/poc/open", true, { url, profile: $("pc-profile").value }); toast("Opened in the test browser" + ($("pc-profile").value ? " for account " + $("pc-profile").value : "") + "."); } catch (e) { toast(e.message); } }

  $("pc-tpl").addEventListener("input", drawFields);
  $("pc-origin").addEventListener("input", buildUrl);
  $("pc-open").addEventListener("click", () => openUrl($("pc-url").value));
  $("pc-copy").addEventListener("click", async () => { try { await navigator.clipboard.writeText($("pc-url").value); toast("The address is copied."); } catch (e) { $("pc-url").select(); } });
  $("pc-clear").addEventListener("click", async () => { try { await api("/api/poc/clear", true); run(); } catch (e) { toast(e.message); } });
  $("pc-new").addEventListener("click", async () => {
    const name = $("pc-name").value.trim() || "my-poc.html";
    try { await api("/api/poc/save", true, { name }); await loadFile(name); run(true); } catch (e) { toast(e.message); }
  });
  $("pc-save").addEventListener("click", async () => {
    try { await api("/api/poc/save", true, { name: $("pc-name").value.trim(), text: $("pc-text").value }); toast("Saved."); run(true); } catch (e) { toast(e.message); }
  });
  $("pc-fopen").addEventListener("click", () => { const n = $("pc-name").value.trim(); if (n) openUrl($("pc-origin").value + "/u/" + n); });
  $("pc-del").addEventListener("click", async () => {
    const n = $("pc-name").value.trim();
    if (!n || !(window.confirm ? window.confirm("Delete " + n + "?") : false)) return;
    try { await api("/api/poc/delete", true, { name: n }); $("pc-name").value = ""; $("pc-text").value = ""; run(true); } catch (e) { toast(e.message); }
  });

  function enter(view) { clearInterval(timer); if (view !== "poc") return; run(true); timer = setInterval(run, 2000); }
  document.addEventListener("shrike:view", (e) => enter(e.detail));
  if (typeof currentView !== "undefined" && currentView === "poc") enter("poc");
})();
