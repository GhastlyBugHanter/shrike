// Sessions, coverage and build reports.
"use strict";
(() => {
  const clickable = (node, fn) => { node.tabIndex = 0; node.addEventListener("click", fn); node.addEventListener("keydown", (e) => { if (e.key === "Enter") fn(); }); };

  // ---- sessions
  let timer = null;
  async function sessions() {
    const d = await api("/api/instances"), tb = $("ss-rows");
    tb.replaceChildren();
    for (const r of d.rows) {
      const tr = el("tr"), act = el("td", "r");
      tr.append(el("td", "name", r.name || "Main"), el("td", null, r.me ? "this one" : r.running ? (r.paused ? "running, paused" : "running") : "closed"),
        el("td", null, r.me ? $("st-scope").textContent : r.program || ""), el("td", "r", String(r.port)));
      if (!r.me) {
        const b = el("button", "btn quiet", r.running ? "Go there" : "Start");
        b.addEventListener("click", () => (r.running ? window.open("/go?session=" + encodeURIComponent(r.name), "_blank", "noopener") : begin(r.name, false)));
        act.append(b);
      }
      tr.append(act);
      tb.append(tr);
    }
    $("ss-pulse").textContent = d.rows.filter((r) => r.running).length + " of " + d.rows.length + (d.rows.length === 1 ? " session is running." : " sessions are running.");
  }
  async function begin(name, copy) {
    const st = $("ss-state");
    st.className = "note inline"; st.textContent = "Starting.";
    try {
      await api("/api/instances/start", true, { name, copy });
      st.textContent = "Started. Its window opens in a few seconds.";
      setTimeout(() => sessions().catch(() => {}), 4000);
    } catch (e) { st.className = "note inline bad"; st.textContent = e.message; }
  }
  $("ss-start").addEventListener("click", () => {
    const name = $("ss-name").value.trim();
    if (!name) return toast("Give the session a name.");
    begin(name, $("ss-copy").checked);
  });
  $("ss-adopt").addEventListener("click", async () => {
    const st = $("ss-astate"), b = $("ss-adopt");
    b.disabled = true; st.className = "note inline"; st.textContent = "Copying. A large history takes a few minutes.";
    try {
      let j = (await api("/api/instances/adopt", true, { name: $("ss-aname").value, folder: $("ss-folder").value })).job;
      while (j.running) { await new Promise((r) => setTimeout(r, 1000)); j = (await api("/api/job?id=" + j.id)).job; }
      if (j.error) throw new Error(j.error);
      st.textContent = "Done. Start the session in the list above.";
      sessions();
    } catch (e) { st.className = "note inline bad"; st.textContent = e.message; }
    b.disabled = false;
  });

  // ---- coverage
  let cov = null;
  const LEFT = /^(not yet|surface)/i;
  function drawCoverage() {
    if (!cov) return;
    const only = $("cv-open").checked, q = $("cv-q").value.trim().toLowerCase();
    const cls = (s) => (LEFT.test(s) ? "lv lv-medium" : /^hit/i.test(s) ? "lv lv-hit" : "lv lv-info");
    const fill = (id, rows, area) => {
      const list = rows.filter((r) => !only || LEFT.test(r.status));
      $(id).replaceChildren(...list.map((r) => {
        const tr = el("tr");
        tr.append(el("td", cls(r.status), r.status), ...(area ? [el("td", "small", r.area)] : []), el("td", null, r.name), el("td", "small", r.note));
        return tr;
      }));
      return list.length;
    };
    $("cv-mcount").textContent = fill("cv-matrix", cov.matrix, true) + " of " + cov.matrix.length;
    $("cv-fcount").textContent = fill("cv-features", cov.features, false) + " of " + cov.features.length;
    const closed = cov.closed.filter((x) => !q || x.toLowerCase().includes(q));
    $("cv-closed").replaceChildren(...closed.slice(0, 400).map((x) => el("li", null, x)));
    $("cv-ccount").textContent = String(cov.closed.length || "");
    $("cv-none").hidden = !!cov.file;
    $("cv-body").hidden = !cov.file;
    $("cv-new").hidden = !!cov.file || !cov.title;
    $("cv-none").textContent = cov.title ? "There is no file for " + cov.title + " yet. Click New file, or choose one you already have." : "Choose a program under Scope and rules first.";
    $("cv-pulse").textContent = cov.file ? cov.left + " rows left to test. Edit the file in " + cov.folder + "." : "What is left to test, from a file you keep for each program.";
    const sel = $("cv-file");
    sel.replaceChildren(new Option("Choose a file", ""), ...cov.files.map((f) => new Option(f.replace(/\.md$/, ""), f)));
    sel.value = cov.file;
  }
  $("cv-open").addEventListener("input", drawCoverage);
  $("cv-q").addEventListener("input", drawCoverage);
  $("cv-new").addEventListener("click", async () => { try { cov = await api("/api/coverage/new", true, {}); drawCoverage(); toast("Created " + cov.file + "."); } catch (e) { toast(e.message); } });
  $("cv-file").addEventListener("input", async () => { try { cov = await api("/api/coverage/file", true, { file: $("cv-file").value }); drawCoverage(); } catch (e) { toast(e.message); } });

  // ---- build reports
  async function builds() {
    const d = await api("/api/builds");
    drawWatch((await api("/api/watch")).rows);
    $("bd-count").textContent = String(d.rows.length || "");
    $("bd-empty").hidden = d.rows.length > 0;
    $("bd-list").replaceChildren(...d.rows.map((r) => {
      const li = el("li");
      li.append(el("span", null, r.name.replace(/^BUILD_DIFF_|\.md$/g, "").replace(/_/g, " ")), el("span", "sub", day(r.ts)));
      clickable(li, async () => {
        try { const x = await api("/api/builds/report?name=" + encodeURIComponent(r.name)); $("bd-title").textContent = r.name; $("bd-text").textContent = x.text; } catch (e) { toast(e.message); }
      });
      return li;
    }));
  }

  // ---- watched targets
  const ago = (t) => { const m = Math.round((Date.now() / 1000 - t) / 60); return m < 2 ? "just now" : m < 120 ? m + " min ago" : Math.round(m / 60) + " h ago"; };
  function drawWatch(rows) {
    $("wt-list").replaceChildren(...rows.map((r) => {
      const li = el("li", "wt-row"), text = el("div", "lk-text"), acts = el("div", "actions");
      text.append(el("strong", null, r.title), el("span", "sub", (r.enabled ? "Every " + r.hours + " hours" : "Off") + (r.last ? ", looked at " + ago(r.last) : ", not looked at yet")));
      for (const x of r.said) text.append(el("span", "sub", x));
      const look = el("button", "btn quiet", "Look now"), sw = el("button", "btn quiet", r.enabled ? "Turn off" : "Turn on");
      look.addEventListener("click", async () => {
        look.disabled = true; look.textContent = "Looking";
        try {
          let j = (await api("/api/watch/look", true, { name: r.name })).job;
          while (j && j.running) { await new Promise((f) => setTimeout(f, 700)); j = (await api("/api/job?id=" + j.id)).job; }
          if (j && j.error) throw new Error(j.error);
          if (j && j.result && !j.result.seen) toast("Another look is going on. Try again in a while.");
        } catch (e) { toast(e.message); }
        builds().catch((e) => toast(e.message));
      });
      sw.addEventListener("click", async () => { try { drawWatch((await api("/api/watch/switch", true, { name: r.name, on: !r.enabled })).rows); } catch (e) { toast(e.message); } });
      acts.append(look, sw); li.append(text, acts);
      return li;
    }));
    if (!rows.length) $("wt-list").append(el("li", "empty", "Nothing is watched. Choose a program under Scope and rules, and add its pages here."));
  }
  $("wt-add").addEventListener("click", async () => {
    try { drawWatch((await api("/api/watch/add", true, { pages: $("wt-pages").value, hosts: $("wt-hosts").value, hours: Number($("wt-hours").value) })).rows); $("wt-pages").value = $("wt-hosts").value = ""; toast("Watching. Click Look now to save the first copy."); }
    catch (e) { toast(e.message); }
  });

  function enter(v) {
    clearInterval(timer);
    const oops = (e) => toast(e.message);
    if (v === "sessions") { sessions().catch(oops); timer = setInterval(() => sessions().catch(() => {}), 5000); }
    if (v === "coverage") api("/api/coverage").then((d) => { cov = d; drawCoverage(); }).catch(oops);
    if (v === "builds") builds().catch(oops);
  }
  document.addEventListener("shrike:view", (e) => enter(e.detail));
  enter(currentView);
})();
