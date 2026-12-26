// Accounts and A/B test view.
"use strict";
(() => {
  let program = "", accounts = [], editing = null, poll = null, lastRows = [], picked = null;
  const VCLASS = { "possible": "v-hit", "held": "v-held", "look": "v-look", "open?": "v-open", "invalid": "v-void", "error": "v-err", "unclear": "v-look", "skipped": "v-skip" };
  const headerText = (a) => a.headers.map(([k, v]) => k + ": " + v).join("\n");

  function drawAccounts() {
    const ul = $("a-list");
    ul.replaceChildren();
    for (const a of accounts) {
      const li = el("li", editing === a.id ? "sel" : null, a.name);
      li.tabIndex = 0;
      li.append(el("span", "sub", (a.headers.length === 1 ? "1 header" : a.headers.length + " headers") + (a.control ? ", checked" : "") + (a.refresh_raw ? ", renews" : "") + (a.program && a.program !== program ? ", other program" : a.program ? "" : ", no program")));
      const go = () => edit(a);
      li.addEventListener("click", go);
      li.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
      ul.append(li);
    }
    $("a-none").hidden = accounts.length > 0 || !$("a-form").hidden;
    for (const [id, first] of [["t-as", null], ["t-base", "The saved response in the history"]]) {
      const sel = $(id), keep = sel.value;
      sel.replaceChildren();
      if (first) sel.append(new Option(first, "0"));
      for (const a of accounts) sel.append(new Option(a.name, String(a.id)));
      if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;
    }
    if (accounts.length >= 2 && $("t-as").value === $("t-base").value) $("t-as").value = String(accounts[1].id);
  }

  function edit(a) {
    editing = a ? a.id : 0;
    $("a-name").value = a ? a.name : "";
    $("a-headers").value = a ? headerText(a) : "";
    $("a-control").value = a ? a.control : "";
    $("a-hosts").value = a ? a.hosts || "" : "";
    $("a-program").textContent = !a ? "The account is tied to the program chosen as scope." : a.program === program ? "" :
      a.program ? "Belongs to another program (" + a.program + "). If you save now, it moves to the chosen program." : "Not tied to a program, so this login is not used. Save it only if it belongs to the program you are testing now. Otherwise click New account.";
    $("a-rflow").value = ""; $("a-rregex").value = a ? a.token_regex || "" : ""; $("a-rheader").value = a ? a.token_header || "" : "";
    $("a-rstate").textContent = a && a.refresh_raw ? "Renewal saved: " + (a.refresh_raw.split("\n")[0] || "").slice(0, 80) : "";
    $("a-refresh").hidden = !a;
    $("a-flow").value = "";
    $("a-del").hidden = !a;
    $("a-form").hidden = false;
    drawAccounts();
  }

  async function load() {
    const d = await api("/api/ab/accounts");
    accounts = d.accounts; program = d.program;
    drawAccounts();
  }

  $("a-new").addEventListener("click", () => edit(null));
  $("a-pull").addEventListener("click", async () => {
    const n = $("a-flow").value.trim();
    if (!/^\d+$/.test(n)) return toast("Enter the number of a request in the history.");
    try {
      const r = await api("/api/ab/from-flow?id=" + n);
      if (!r.headers.length) return toast("That request carries no login (no cookie or token).");
      $("a-headers").value = r.headers.map(([k, v]) => k + ": " + v).join("\n");
      toast("Loaded " + r.headers.length + (r.headers.length === 1 ? " header" : " headers") + " from " + r.host + ". Save the account to keep them.");
    } catch (e) { toast(e.message); }
  });
  $("a-save").addEventListener("click", async () => {
    try {
      const r = await api("/api/ab/account", true, { id: editing || 0, name: $("a-name").value, headers: $("a-headers").value, control: $("a-control").value, hosts: $("a-hosts").value });
      accounts = r.accounts; editing = r.id;
      $("a-del").hidden = false; $("a-program").textContent = "";
      drawAccounts();
      toast("The account is saved.");
    } catch (e) { toast(e.message); }
  });
  $("a-rsave").addEventListener("click", async () => {
    if (!editing) return toast("Save the account first.");
    try {
      const r = await api("/api/ab/refresh-setup", true, { id: editing, flow_id: $("a-rflow").value.trim(), token_regex: $("a-rregex").value.trim(), token_header: $("a-rheader").value.trim() });
      accounts = r.accounts; edit(accounts.find((a) => a.id === editing)); toast("The renewal is saved.");
    } catch (e) { toast(e.message); }
  });
  $("a-rnow").addEventListener("click", async () => {
    if (!editing) return;
    $("a-rstate").textContent = "Renewing.";
    try {
      const r = await api("/api/ab/refresh", true, { id: editing });
      accounts = r.accounts; edit(accounts.find((a) => a.id === editing)); $("a-rstate").textContent = r.message;
    } catch (e) { $("a-rstate").textContent = e.message; }
  });
  $("a-del").addEventListener("click", async () => {
    if (!editing) return;
    try { accounts = (await api("/api/ab/account/delete?id=" + editing, true)).accounts; } catch (e) { return toast(e.message); }
    editing = null; $("a-form").hidden = true;
    drawAccounts();
  });

  function drawJob(j) {
    lastRows = j.rows;
    $("t-out").hidden = !j.rows.length && !j.error;
    const tb = $("t-rows");
    tb.replaceChildren();
    const cell = (x) => el("td", "r " + (x ? (x.status == null ? "serr" : "s" + String(x.status).charAt(0)) : "dim"), x ? (x.status == null ? "error" : String(x.status)) : "");
    for (const r of j.rows) {
      const tr = el("tr", picked === r.nr ? "sel" : null);
      tr.tabIndex = 0;
      tr.append(el("td", "r dim", String(r.nr)), el("td", "m", r.method), el("td", "path", r.path), cell(r.base), cell(r.test), cell(r.anon),
        el("td", "v " + (VCLASS[r.verdict] || ""), r.verdict), el("td", null, r.why));
      const go = () => diff(r);
      tr.addEventListener("click", go);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
      tb.append(tr);
    }
    const hits = j.rows.filter((r) => r.verdict === "possible").length, held = j.rows.filter((r) => r.verdict === "held").length;
    $("t-sum").textContent = j.rows.length ? hits + " to check by hand, " + held + " held, " + (j.rows.length - hits - held) + " other" : "";
    const st = $("t-state");
    st.className = "note inline" + (j.error ? " bad" : "");
    st.textContent = j.error ? j.error : j.running ? "Sending, " + j.done + " of " + j.total + " done." : j.note || (j.total ? "Done." : "");
    $("t-run").disabled = j.running;
    $("t-stop").hidden = !j.running;
    if (!j.running && poll) { clearInterval(poll); poll = null; }
  }

  async function diff(r) {
    picked = r.nr;
    for (const tr of $("t-rows").children) tr.classList.toggle("sel", tr.firstChild.textContent === String(r.nr));
    const box = $("t-diff-box");
    if (!r.base || !r.test) { box.hidden = true; return; }
    let d;
    try { d = await api("/api/repeater/diff?" + new URLSearchParams({ a: r.base.id, b: r.test.id })); } catch (e) { return toast(e.message); }
    const pre = $("t-diff");
    pre.replaceChildren();
    $("t-diff-title").textContent = d.same ? "Request " + r.nr + ": the test account got exactly the same response as the owner" : "Request " + r.nr + ": the owner's response against the test account's";
    for (const line of d.lines) pre.append(el("span", line.startsWith("@@") ? "hunk" : line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : null, line + "\n"));
    box.hidden = false;
  }

  const refresh = () => api("/api/ab/job").then(drawJob).catch(() => {});
  $("t-run").addEventListener("click", async () => {
    picked = null; $("t-diff-box").hidden = true;
    try {
      await api("/api/ab/run", true, { flows: $("t-flows").value, as_id: Number($("t-as").value), base_id: Number($("t-base").value),
        anon: $("t-anon").checked, changing: $("t-changing").checked, check: $("t-changing").checked ? Number($("t-check").value.trim()) || 0 : 0, marker: $("t-marker").value });
    } catch (e) { const st = $("t-state"); st.className = "note inline bad"; st.textContent = e.message; return; }
    refresh();
    if (!poll) poll = setInterval(refresh, 700);
  });
  $("t-changing").addEventListener("change", () => { for (const id of ["t-check-box", "t-check-note"]) $(id).hidden = !$("t-changing").checked; });
  $("t-stop").addEventListener("click", () => api("/api/ab/stop", true).catch(() => {}));

  async function enter(v) {
    if (v !== "accounts") { if (poll) { clearInterval(poll); poll = null; } return; }
    const from = location.hash.split("/")[1];
    if (from && /^\d+$/.test(from)) {
      const box = $("t-flows"), have = box.value.split(",").map((x) => x.trim()).filter(Boolean);
      if (!have.includes(from)) box.value = have.concat(from).join(", ");
      history.replaceState(null, "", "#accounts");
    }
    try { await load(); } catch (e) { toast(e.message); }
    try {
      const s = await api("/api/scope"), b = $("a-banner");
      const why = s.paused ? "All traffic is paused, so the test cannot send." : !s.defined ? "No scope is chosen, so the test cannot send. Choose a program under Scope and rules." :
        !s.rules_read ? "The rules are not confirmed, so the test cannot send. Tick the box under Scope and rules." : "";
      b.hidden = !why; b.textContent = why;
    } catch (e) { /* the run itself reports problems */ }
    const j = await api("/api/ab/job").catch(() => null);
    if (j) { drawJob(j); if (j.running && !poll) poll = setInterval(refresh, 700); }
  }
  document.addEventListener("shrike:view", (e) => enter(e.detail));
  enter(currentView);
})();
