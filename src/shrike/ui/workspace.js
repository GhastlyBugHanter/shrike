// Workspace view: notes per program, with handover and evidence exports.
"use strict";
(() => {
  let page = null, rulesTimer = null, rulesDirty = false;
  const LEAD = [["open", "Open"], ["candidate", "Candidate"], ["closed", "Closed, no finding"]];
  const send = (path, body) => api(path, true, Object.assign({ program: page.program }, body)).then(draw);

  function row(kind, it) {
    const li = el("li", it.state === "done" ? "done" : null);
    if (kind === "cleanup") {
      const cb = el("input");
      cb.type = "checkbox"; cb.checked = it.state === "done";
      cb.setAttribute("aria-label", "Cleaned up");
      cb.addEventListener("input", () => send("/api/workspace/item", { id: it.id, kind, text: it.text, state: cb.checked ? "done" : "todo" }).catch((e) => toast(e.message)));
      li.append(cb);
    }
    if (it.flow_id) {
      const ref = el("button", "ref", kind === "saved" && it.method ? it.flow_id + " " + it.method + " " + it.host + it.path : "request " + it.flow_id);
      ref.title = "Open the request in Proxy";
      ref.addEventListener("click", () => { history.replaceState(null, "", "#proxy/" + it.flow_id); show("proxy"); });
      li.append(ref);
    }
    const inp = el("input");
    inp.type = "text"; inp.value = it.text;
    inp.placeholder = kind === "saved" ? "Note" : "";
    inp.setAttribute("aria-label", "Text");
    inp.addEventListener("change", () => send("/api/workspace/item", { id: it.id, kind, text: inp.value }).catch((e) => toast(e.message)));
    li.append(inp);
    if (kind === "lead") {
      const sel = el("select", "st-" + it.state);
      for (const [v, label] of LEAD) sel.append(new Option(label, v));
      sel.value = it.state;
      sel.setAttribute("aria-label", "Status");
      sel.addEventListener("input", () => send("/api/workspace/item", { id: it.id, kind, text: inp.value, state: sel.value }).catch((e) => toast(e.message)));
      li.append(sel);
    }
    const del = el("button", "x", "Remove");
    del.addEventListener("click", () => api("/api/workspace/delete?id=" + it.id, true, { program: page.program }).then(draw).catch((e) => toast(e.message)));
    li.append(del);
    return li;
  }

  function draw(p) {
    // Answers to changes carry only the page itself; the program list and the active program come from a full load.
    const programs = p.programs || (page ? page.programs : []), current = p.current || (page ? page.current : p.program);
    page = Object.assign(p, { programs, current });
    $("w-pulse").textContent = (page.name || "General") + (page.program === page.current ? ", the program you are testing now." : ", not the program you are testing now.");
    const sel = $("w-program");
    sel.replaceChildren(...page.programs.map((x) => new Option((x.name || "General") + (x.items ? " (" + x.items + ")" : ""), x.program)));
    sel.value = page.program;
    if (!rulesDirty && document.activeElement !== $("w-rules")) $("w-rules").value = page.rules;
    for (const kind of ["lead", "avoid", "cleanup", "saved"]) $("w-" + kind).replaceChildren(...page.items[kind].map((it) => row(kind, it)));
    const left = page.items.cleanup.filter((x) => x.state !== "done").length;
    $("w-clean-count").textContent = page.items.cleanup.length ? left + " left of " + page.items.cleanup.length : "";
    $("w-saved-none").hidden = page.items.saved.length > 0;
  }

  const load = (program) => api("/api/workspace" + (program ? "?program=" + encodeURIComponent(program) : "")).then(draw);

  for (const b of document.querySelectorAll("[data-add]")) {
    const kind = b.dataset.add, box = $("w-" + kind + "-new");
    const add = () => {
      if (!box.value.trim()) return;
      const body = { kind, text: box.value };
      if (kind === "lead" && $("w-lead-flow").value.trim()) body.flow_id = $("w-lead-flow").value.trim();
      send("/api/workspace/item", body).then(() => { box.value = ""; if (kind === "lead") $("w-lead-flow").value = ""; box.focus(); }).catch((e) => toast(e.message));
    };
    b.addEventListener("click", add);
    box.addEventListener("keydown", (e) => { if (e.key === "Enter") add(); });
  }
  async function saveRules() {
    clearTimeout(rulesTimer);
    if (!rulesDirty) return;
    const text = $("w-rules").value;
    await api("/api/workspace/rules", true, { program: page.program, text });
    page.rules = text;
    if ($("w-rules").value === text) { rulesDirty = false; $("w-rules-state").textContent = "Saved."; }
  }
  $("w-rules").addEventListener("input", () => {
    rulesDirty = true;                           // until it is saved, nothing may write over what you type
    $("w-rules-state").textContent = "";
    clearTimeout(rulesTimer);
    rulesTimer = setTimeout(() => saveRules().catch((e) => toast(e.message)), 700);
  });
  $("w-program").addEventListener("input", () => { const next = $("w-program").value; $("w-out").hidden = true; saveRules().then(() => load(next)).catch((e) => { $("w-program").value = page.program; toast(e.message); }); });
  $("w-handover").addEventListener("click", async () => {
    try {
      await saveRules();
      const r = await api("/api/workspace/handover", true, { program: page.program });
      $("w-out-path").textContent = "Saved as " + r.path + ". Logins are not included.";
      $("w-out-text").textContent = r.text;
      $("w-out").hidden = false;
      $("w-out").scrollIntoView({ block: "start" });
    } catch (e) { toast(e.message); }
  });
  $("w-copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("w-out-text").textContent); toast("The handover is copied."); }
    catch (e) { toast("Could not copy. Select the text and copy it by hand."); }
  });
  $("w-ev-check").addEventListener("click", async () => {
    const st = $("w-ev-state"), ul = $("w-ev-list");
    st.className = "note inline"; st.textContent = "Checking.";
    try {
      const r = await api("/api/workspace/check", true, { flows: $("w-ev-flows").value });
      ul.replaceChildren(...r.rows.map((x) => {
        const li = el("li", "c-" + x.level);
        li.append(el("b", null, { ok: "OK", warning: "Look", error: "Fix" }[x.level] || x.level), el("span", null, x.text + (x.flows.length ? " Requests: " + x.flows.join(", ") : "")));
        return li;
      }));
      ul.hidden = false;
      st.textContent = r.ready ? "Nothing to fix. Read the lines marked Look." : "Not ready yet.";
    } catch (e) { ul.hidden = true; st.className = "note inline bad"; st.textContent = e.message; }
  });
  $("w-ev-go").addEventListener("click", async () => {
    const st = $("w-ev-state");
    try {
      const r = await api("/api/workspace/evidence", true, { program: page.program, title: $("w-ev-title").value, flows: $("w-ev-flows").value, redact: $("w-ev-redact").checked, keep: $("w-ev-keep").value });
      st.className = "note inline"; st.textContent = r.flows + " requests saved in " + r.path;
    } catch (e) { st.className = "note inline bad"; st.textContent = e.message; }
  });

  const enter = (v) => { if (v === "workspace") { $("w-out").hidden = true; saveRules().then(() => load()).catch((e) => toast(e.message)); } else saveRules().catch((e) => toast(e.message)); };
  document.addEventListener("shrike:view", (e) => enter(e.detail));
  enter(currentView);
})();
