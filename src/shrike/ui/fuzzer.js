// Fuzzer view.
"use strict";
(() => {
  let baseFlow = 0;       // the recorded request it came from: unchanged binary parts are sent from there
  let rows = [], poll = null, sortKey = "n", sortDir = 1, picked = null, planTimer = null;
  const KEEP = ["f-target", "f-raw", "f-lines", "f-from", "f-to", "f-step", "f-pad", "f-grep", "f-kind", "f-mode"];
  const remember = () => { try { localStorage.setItem("shrike-fuzzer", JSON.stringify(Object.fromEntries(KEEP.map((k) => [k, $(k).value])))); } catch (e) { /* storage may be off */ } };
  const recall = () => { try { const d = JSON.parse(localStorage.getItem("shrike-fuzzer") || "{}"); for (const k of KEEP) if (d[k] != null) $(k).value = d[k]; } catch (e) { /* nothing saved */ } };

  const source = () => {
    const kind = $("f-kind").value;
    if (kind === "range") return { kind, from: $("f-from").value, to: $("f-to").value, step: $("f-step").value, pad: $("f-pad").value };
    if (kind === "file") return { kind, name: $("f-file").value };
    return { kind, text: $("f-lines").value };
  };
  const body = () => ({ flow_id: baseFlow, target: $("f-target").value, raw: $("f-raw").value, mode: $("f-mode").value, source: source(), grep: $("f-grep").value, exact: $("f-exact").checked });

  function boxes() {
    const k = $("f-kind").value;
    $("f-box-lines").hidden = k !== "lines"; $("f-box-range").hidden = k !== "range"; $("f-box-file").hidden = k !== "file";
  }

  async function plan() {
    const out = $("f-plan");
    if (!$("f-raw").value.trim()) { out.textContent = ""; return; }
    try {
      const p = await api("/api/fuzzer/plan", true, body());
      const t = p.seconds < 90 ? p.seconds + " seconds" : Math.round(p.seconds / 60) + " minutes";
      out.className = "note" + (p.requests - 1 > p.max ? " bad" : "");
      out.textContent = p.positions + (p.positions === 1 ? " position" : " positions") + " and " + p.payloads + (p.payloads === 1 ? " value" : " values") + " make " + p.requests + " requests with the original, about " + t + " at " + p.rate + " per second." +
        (p.cut ? " The list is longer than the limit and was cut." : "") + (p.requests - 1 > p.max ? " At most " + p.max + " per run." : "");
    } catch (e) { out.className = "note bad"; out.textContent = e.message; }
  }
  const replan = () => { remember(); clearTimeout(planTimer); planTimer = setTimeout(plan, 350); };

  // A row stands out when it differs from what most payloads got (not from the original, which is often the odd one).
  function markOdd() {
    const sent = rows.filter((r) => r.n > 0 && r.status != null);
    const count = {};
    for (const r of sent) count[r.status] = (count[r.status] || 0) + 1;
    const usual = Number(Object.keys(count).sort((a, b) => count[b] - count[a])[0]);
    const lens = sent.filter((r) => r.status === usual).map((r) => r.len || 0).sort((a, b) => a - b);
    const mid = lens.length ? lens[Math.floor(lens.length / 2)] : 0;
    for (const r of rows) {
      r.odd = r.n > 0 && (r.grep === true || (r.status != null && sent.length > 2 && (r.status !== usual || Math.abs((r.len || 0) - mid) > Math.max(50, mid * 0.1))));
      r.why = r.grep === true ? "Contains the text." : !r.odd ? "" : r.status !== usual ? "Another status than most (" + usual + ")." : "Another size than most.";
    }
  }

  function draw() {
    markOdd();
    const only = $("f-only").checked;
    const list = rows.filter((r) => !only || r.odd || r.n === 0).sort((a, b) => {
      const x = a[sortKey], y = b[sortKey];
      return (x == null ? -1 : y == null ? 1 : x < y ? -1 : x > y ? 1 : 0) * sortDir || a.n - b.n;
    });
    const tb = $("f-rows");
    tb.replaceChildren();
    for (const r of list.slice(0, 2000)) {
      const tr = el("tr", (r.n === 0 ? "base" : r.odd ? "odd" : "") + (picked === r.n ? " sel" : ""));
      tr.tabIndex = 0;
      const st = r.status == null ? el("td", "r " + (r.flow ? "serr" : "dim"), r.flow ? "error" : "") : el("td", "r s" + String(r.status).charAt(0), String(r.status));
      const note = r.note || r.why;
      tr.append(el("td", "r", String(r.n)), el("td", "dim", r.pos == null ? "" : r.pos === 0 ? "all" : String(r.pos)), el("td", "val", r.payload), st,
        el("td", "r dim", r.len == null ? "" : shrikeSize(r.len)), el("td", "r dim", r.ms == null ? "" : String(r.ms)), el("td", "dim", note));
      const go = () => openRow(r);
      tr.addEventListener("click", go);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
      tb.append(tr);
    }
    const odd = rows.filter((r) => r.odd).length;
    $("f-sum").textContent = rows.length ? rows.length + " sent, " + odd + " stand out" + (list.length > 2000 ? ", showing 2000" : "") : "";
    $("f-out").hidden = !rows.length;
  }

  async function openRow(r) {
    picked = r.n;
    for (const tr of $("f-rows").children) tr.classList.toggle("sel", tr.firstChild.textContent === String(r.n));
    const box = $("f-resp-box");
    if (!r.flow) { box.hidden = true; return; }
    let f;
    try { f = await api("/api/proxy/flow?id=" + r.flow); } catch (e) { return toast(e.message); }
    $("f-resp-title").textContent = "Response for the value " + r.payload;
    if (f.status != null) shrikeHttp($("f-resp"), (f.http_version || "") + " " + f.status, f.resp_headers, f.resp_body);
    else $("f-resp").replaceChildren(el("span", "meta", "No response: " + (f.error || "unknown error")));
    box.hidden = false;
  }

  async function refresh() {
    let j;
    try { j = await api("/api/fuzzer/job?since=" + rows.length); } catch (e) { return; }
    if (j.done < rows.length) rows = [];
    if (j.rows.length) { rows = rows.concat(j.rows); draw(); }
    const st = $("f-state");
    st.className = "note inline" + (j.error ? " bad" : "");
    st.textContent = j.error ? j.error : j.running ? j.done + " of " + j.total + " sent." : j.note || (j.total ? "Done." : "");
    $("f-bar").hidden = !j.running; $("f-bar").max = j.total || 1; $("f-bar").value = j.done;
    $("f-run").disabled = j.running;
    $("f-stop").hidden = !j.running;
    if (!j.running && poll) { clearInterval(poll); poll = null; if (j.rows.length === 1000) refresh(); }
  }

  $("f-run").addEventListener("click", async () => {
    rows = []; picked = null; $("f-resp-box").hidden = true; draw();
    try { await api("/api/fuzzer/run", true, body()); }
    catch (e) { const st = $("f-state"); st.className = "note inline bad"; st.textContent = e.message; return; }
    refresh();
    if (!poll) poll = setInterval(refresh, 800);
  });
  $("f-stop").addEventListener("click", () => api("/api/fuzzer/stop", true).catch(() => {}));
  $("f-mark").addEventListener("click", () => {
    const t = $("f-raw"), a = t.selectionStart, b = t.selectionEnd;
    if (a === b) return toast("First select the text to replace, for example an id.");
    t.value = t.value.slice(0, a) + "§" + t.value.slice(a, b) + "§" + t.value.slice(b);
    t.focus(); t.setSelectionRange(a, b + 2);
    replan();
  });
  $("f-clear").addEventListener("click", () => { $("f-raw").value = $("f-raw").value.split("§").join(""); replan(); });
  $("f-only").addEventListener("input", draw);
  $("f-raw").addEventListener("input", () => { if (!$("f-raw").value.trim()) baseFlow = 0; });
  for (const th of document.querySelectorAll(".fz th[data-sort]")) th.addEventListener("click", () => {
    sortDir = sortKey === th.dataset.sort ? -sortDir : 1; sortKey = th.dataset.sort; draw();
  });
  for (const id of KEEP.concat(["f-exact", "f-file"])) $(id).addEventListener("input", () => { boxes(); replan(); });

  window.shrikeFuzzLoad = (d) => { baseFlow = d.flow_id || 0; $("f-target").value = d.target; $("f-raw").value = d.raw; remember(); };

  async function enter(v) {
    if (v !== "fuzzer") { if (poll) { clearInterval(poll); poll = null; } return; }
    const from = location.hash.split("/")[1];
    if (from && /^\d+$/.test(from)) {
      try { window.shrikeFuzzLoad(await api("/api/fuzzer/from-flow?id=" + from, true)); } catch (e) { toast(e.message); }
      history.replaceState(null, "", "#fuzzer");
    }
    try {
      const w = await api("/api/fuzzer/wordlists"), sel = $("f-file"), keep = sel.value;
      sel.replaceChildren(...w.files.map((f) => new Option(f.name + " (" + shrikeSize(f.size) + ")", f.name)));
      if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;
      $("f-folder").textContent = w.files.length ? "" : "The folder is empty. Put text files in " + w.folder + ".";
    } catch (e) { /* shown when a run is started */ }
    try {
      const s = await api("/api/scope"), b = $("f-banner");
      const why = s.paused ? "All traffic is paused, so the fuzzer cannot send." : !s.defined ? "No scope is chosen, so the fuzzer cannot send. Choose a program under Scope and rules." :
        !s.rules_read ? "The rules are not confirmed, so the fuzzer cannot send. Confirm them under Scope and rules." : "";
      b.hidden = !why; b.textContent = why;
    } catch (e) { /* the run itself reports problems */ }
    boxes(); plan();
    rows = []; await refresh();
    const j = await api("/api/fuzzer/job?since=999999").catch(() => null);
    if (j && j.running && !poll) poll = setInterval(refresh, 800);
  }
  recall();
  document.addEventListener("shrike:view", (e) => enter(e.detail));
  enter(currentView);
})();
