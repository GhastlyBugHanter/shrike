// Repeater view.
"use strict";
(() => {
  let item = null, shown = null, picked = [];
  const ms = (s) => (s == null ? "" : Math.round(s * 1000) + " ms");

  async function list() {
    const data = await api("/api/repeater");
    $("r-count").max = String(data.burst_max || 2);
    $("r-count").title = "How many at once, at most " + (data.burst_max || 2) + " under the program limit";
    const ul = $("r-items");
    ul.replaceChildren();
    for (const it of data.items) {
      const li = el("li", item && item.id === it.id ? "sel" : null);
      li.tabIndex = 0;
      li.append(el("span", "nm", it.name || "Untitled"), el("span", "sub", it.target.replace(/^https?:\/\//, "") + (it.sends ? ", sent " + it.sends + (it.sends === 1 ? " time" : " times") : "")));
      const go = () => open(it.id);
      li.addEventListener("click", go);
      li.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
      ul.append(li);
    }
    $("r-none").hidden = data.items.length > 0;
    return data.items;
  }

  function drawSends() {
    const ul = $("r-sends");
    ul.replaceChildren();
    for (const s of item.sends) {
      const li = el("li", shown === s.flow_id ? "sel" : null);
      const cb = el("input");
      cb.type = "checkbox";
      cb.checked = picked.includes(s.flow_id);
      cb.setAttribute("aria-label", "Compare response " + s.flow_id);
      cb.addEventListener("click", (e) => {
        e.stopPropagation();
        picked = cb.checked ? picked.concat(s.flow_id).slice(-2) : picked.filter((x) => x !== s.flow_id);
        drawSends(); diff();
      });
      const st = s.status == null ? el("span", "serr", "error") : el("span", "s" + String(s.status).charAt(0), String(s.status));
      li.append(cb, el("span", "dim", when(s.ts)), st, el("span", "dim", shrikeSize(s.resp_len) + (s.duration != null ? ", " + ms(s.duration) : "")));
      li.addEventListener("click", () => showFlow(s.flow_id));
      ul.append(li);
    }
    $("r-out").hidden = !item.sends.length;
  }

  async function showFlow(id) {
    let f;
    try { f = await api("/api/proxy/flow?id=" + id); } catch (e) { return toast(e.message); }
    shown = id;
    if (f.status != null) shrikeHttp($("r-resp"), (f.http_version || "") + " " + f.status, f.resp_headers, f.resp_body);
    else $("r-resp").replaceChildren(el("span", "meta", "No response: " + (f.error || "unknown error")));
    $("r-resp-title").textContent = "Response" + (f.duration != null ? " after " + ms(f.duration) : "");
    drawSends();
  }

  async function diff() {
    const box = $("r-diff-box");
    if (picked.length !== 2) { box.hidden = true; return; }
    const [a, b] = picked.slice().sort((x, y) => x - y);
    let d;
    try { d = await api("/api/repeater/diff?" + new URLSearchParams({ a, b })); } catch (e) { return toast(e.message); }
    const pre = $("r-diff");
    pre.replaceChildren();
    $("r-diff-title").textContent = d.same ? "The responses are identical" : "Difference between the two responses";
    for (const line of d.lines) {
      const cls = line.startsWith("@@") ? "hunk" : line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : null;
      pre.append(el("span", cls, line + "\n"));
    }
    if (d.cut) pre.append(el("span", "meta", "Showing the first 3000 lines."));
    box.hidden = false;
  }

  function fill(it) {
    item = it; picked = []; shown = null;
    $("r-name").value = it.name;
    $("r-target").value = it.target;
    $("r-raw").value = it.raw;
    $("r-state").textContent = "";
    $("r-editor").hidden = false;
    $("r-diff-box").hidden = true;
    history.replaceState(null, "", "#repeater/" + it.id);
    drawSends();
    if (it.sends.length) showFlow(it.sends[0].flow_id);
  }

  async function open(id) {
    try { fill(await api("/api/repeater/item?id=" + id)); await list(); } catch (e) { toast(e.message); }
  }
  const payload = () => ({ id: item.id, name: $("r-name").value, target: $("r-target").value, raw: $("r-raw").value });

  $("r-send").addEventListener("click", async () => {
    if (!item) return;
    const btn = $("r-send"), state = $("r-state");
    btn.disabled = true; state.className = "note inline"; state.textContent = "Sending.";
    try {
      const r = await api("/api/repeater/send", true, payload());
      item = r.item;
      state.textContent = "";
      await showFlow(r.flow_id);
      list();
    } catch (e) { state.className = "note inline bad"; state.textContent = e.message; }
    btn.disabled = false;
  });
  $("r-burst").addEventListener("click", async () => {
    if (!item) return;
    const btn = $("r-burst"), state = $("r-state"), n = Number($("r-count").value) || 2;
    btn.disabled = true; $("r-send").disabled = true; state.className = "note inline"; state.textContent = "Sending " + n + " at once.";
    try {
      const r = await api("/api/repeater/burst", true, Object.assign(payload(), { count: n }));
      item = r.item;
      const tally = {};
      for (const x of r.summary) { const k = x.status == null ? "error" : x.status + " (" + shrikeSize(x.len) + ")"; tally[k] = (tally[k] || 0) + 1; }
      state.textContent = n + " responses: " + Object.entries(tally).map(([k, v]) => v + " × " + k).join(", ") + (Object.keys(tally).length > 1 ? ". They differ. Compare them below." : ".");
      picked = r.flow_ids.slice(0, 2);
      await showFlow(r.flow_ids[0]);
      diff();
      list();
    } catch (e) { state.className = "note inline bad"; state.textContent = e.message; }
    btn.disabled = false; $("r-send").disabled = false;
  });
  $("r-h2").addEventListener("click", () => {
    const ta = $("r-raw"), lines = ta.value.split("\n");
    lines[0] = /\sHTTP\/2(\.0)?\s*$/i.test(lines[0]) ? lines[0].replace(/\sHTTP\/2(\.0)?\s*$/i, " HTTP/1.1")
      : /\sHTTP\/[\d.]+\s*$/i.test(lines[0]) ? lines[0].replace(/\sHTTP\/[\d.]+\s*$/i, " HTTP/2") : lines[0].trimEnd() + " HTTP/2";
    ta.value = lines.join("\n");
    ta.dispatchEvent(new Event("input"));
    toast(/HTTP\/2/.test(lines[0]) ? "Now sent as HTTP/2." : "Now sent as HTTP/1.1.");
  });
  $("r-to-fuzz").addEventListener("click", () => {
    if (!item) return;
    window.shrikeFuzzLoad({ target: $("r-target").value, raw: $("r-raw").value, flow_id: item.base_flow });
    show("fuzzer");
  });
  $("r-raw").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) $("r-send").click(); });
  let deb;
  for (const id of ["r-name", "r-target", "r-raw"]) $(id).addEventListener("input", () => {
    clearTimeout(deb);
    deb = setTimeout(() => { if (item) api("/api/repeater/save", true, payload()).then(list).catch(() => {}); }, 800);
  });
  $("r-new").addEventListener("click", async () => { try { fill(await api("/api/repeater/new", true, {})); list(); } catch (e) { toast(e.message); } });
  $("r-delete").addEventListener("click", async () => {
    if (!item) return;
    try { await api("/api/repeater/delete?id=" + item.id, true); } catch (e) { return toast(e.message); }
    item = null;
    $("r-editor").hidden = true; $("r-out").hidden = true;
    history.replaceState(null, "", "#repeater");
    toast("The request is deleted. Everything you sent is still in the history.");
    list();
  });

  async function enter(v) {
    if (v !== "repeater") return;
    const want = Number(location.hash.split("/")[1]);
    let items = [];
    try { items = await list(); } catch (e) { return toast(e.message); }
    try {
      const s = await api("/api/scope");
      const b = $("r-banner");
      const why = s.paused ? "All traffic is paused, so Repeater cannot send." : !s.defined ? "No scope is chosen, so Repeater cannot send. Choose a program under Scope and rules." :
        !s.rules_read ? "The rules are not confirmed, so Repeater cannot send. Tick the box under Scope and rules." : "";
      b.hidden = !why; b.textContent = why;
    } catch (e) { /* the send itself reports problems */ }
    const pair = (location.hash.split("/")[2] || "").split("-").map(Number).filter(Boolean);   // #repeater/3/12-13 opens a comparison
    if (want && (!item || item.id !== want)) { await open(want); if (pair.length === 2) { picked = pair; drawSends(); diff(); } }
    else if (!item && items.length) open(items[0].id);
  }
  document.addEventListener("shrike:view", (e) => enter(e.detail));
  enter(currentView);
})();
