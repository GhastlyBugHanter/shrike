// Brief watch: dated copies of the active program's brief and scope, and what changed between them.
"use strict";
(() => {
  let st = null;
  const when = (ts) => (ts ? day(ts) : "unknown");
  const daysAgo = (ts) => Math.max(0, Math.floor((Date.now() / 1000 - ts) / 86400));

  function drawDiff(pre, title, lines, label) {
    pre.replaceChildren();
    title.hidden = !lines.length;
    pre.hidden = !lines.length;
    title.textContent = label;
    for (const line of lines) pre.append(el("span", line.startsWith("@@") ? "hunk" : line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : null, line + "\n"));
  }

  function draw() {
    const has = !!(st && st.program);
    $("bf-none").hidden = has;
    $("bf-body").hidden = !has;
    $("bf-fetch").disabled = !has || !st.auto;
    if (!has) { $("bf-pulse").textContent = "Choose a program under Scope and rules first."; return; }
    const p = st.program, vs = st.versions;
    let pulse = p.name + " (" + plat(p.platform) + "). ";
    if (vs.length) {
      pulse += "Last changed " + when(st.last_change) + " (" + st.days_since_change + (st.days_since_change === 1 ? " day" : " days") + " ago). " + st.changes_30d + (st.changes_30d === 1 ? " change" : " changes") + " in the last 30 days, " +
        st.total + (st.complete ? "" : "+") + " versions since " + day(st.first_version) + ". Fetched " + when(st.fetched) + ".";
    } else if (st.auto) pulse += "Not fetched yet. Click Fetch from the platform.";
    else pulse += "This platform is not read automatically. Paste the brief below to save a dated copy.";
    $("bf-pulse").textContent = pulse;

    const vt = $("bf-versions");
    vt.replaceChildren();
    for (const v of vs.slice(0, 40)) {
      const tr = el("tr");
      tr.append(el("td", "small", when(v.at)), el("td", "r", String(daysAgo(v.at))), el("td", null, v.tags || "brief"), el("td", "small", v.by), el("td", "small", v.state));
      vt.append(tr);
    }
    $("bf-vpane").hidden = $("bf-dpane").hidden = !vs.length;
    drawDiff($("bf-diff"), $("bf-diff-title"), st.diff, "Changed in the latest version, compared with the one from " + when(st.diff_from));
    $("bf-nodiff").hidden = !vs.length || st.diff.length > 0;

    const tb = $("bf-targets");
    tb.replaceChildren();
    let n = 0;
    for (const g of st.groups) {
      const head = el("tr");
      const cell = el("td", "group", g.name + (g.in_scope ? "" : " (out of scope)") + (g.rewards ? "   " + g.rewards : ""));
      cell.colSpan = 4;
            head.append(cell);
      tb.append(head);
      for (const t of g.targets) {
        const tr = el("tr"), name = el("td", "path", t.name || t.uri);
        if (t.new) name.prepend(el("span", "lv lv-medium", "new"), " ");
        tr.append(name, el("td", "small", t.uri), el("td", "small", t.category), el("td", "small", t.tags));
        tb.append(tr);
        n++;
      }
    }
    $("bf-tpane").hidden = !st.groups.length;
    $("bf-tcount").textContent = n ? String(n) : "";
    $("bf-known").hidden = st.known_issues == null;
    $("bf-known").textContent = st.known_issues ? "The program has a list of known issues. Read it on the program page before you test or report: anything on it counts as a duplicate." :
      "The program has no list of known issues.";

    const last = st.pastes[st.pastes.length - 1];
    $("bf-pinfo").textContent = last ? "Latest copy: " + when(last.at) + " (" + last.lines + " lines), last checked " + when(last.checked) + ". " + st.pastes.length + (st.pastes.length === 1 ? " copy" : " copies") + " saved." :
      "No pasted copy yet.";
    drawDiff($("bf-pdiff"), $("bf-pdiff-title"), st.paste_diff, "Changed since the previous copy");
  }

  const load = () => api("/api/brief").then((d) => { st = d; draw(); }).catch((e) => toast(e.message));

  $("bf-fetch").addEventListener("click", async () => {
    const b = $("bf-fetch");
    b.disabled = true;
    $("bf-pulse").textContent = "Fetching from the platform.";
    try { st = await api("/api/brief/fetch", true, {}); draw(); toast(st.diff.length ? "Fetched. The brief has changed, see the difference." : "Fetched."); }
    catch (e) { toast(e.message); await load(); }
    b.disabled = false;
  });
  $("bf-save").addEventListener("click", async () => {
    const text = $("bf-text").value;
    if (text.trim().length < 40) return toast("Paste the whole brief first.");
    try { st = await api("/api/brief/paste", true, { text }); $("bf-text").value = ""; draw(); toast(st.paste_diff.length ? "Saved. The text differs from the previous copy." : "Saved."); }
    catch (e) { toast(e.message); }
  });

  document.addEventListener("shrike:view", (e) => { if (e.detail === "brief") load(); });
  if (currentView === "brief") load();
})();
