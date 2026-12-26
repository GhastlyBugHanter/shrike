// Scope and safety view.
"use strict";
(() => {
  let view = null, dirty = false, saving = false;
  const lines = (id) => $(id).value.split("\n").map((x) => x.trim()).filter(Boolean);

  let sure = "";
  async function answerAll(yes) {
    const asks = view.ai_ask || [], many = yes ? asks.filter((x) => x.kind !== "delete") : asks, ids = many.map((x) => x.id).join();
    if (yes && sure !== ids) { sure = ids; draw(view); return; }
    sure = "";
    let done = 0;
    for (const x of many) { try { await api("/api/scope/answer", true, { id: x.id, yes }); done++; } catch (e) { /* answered or gone already */ } }
    toast(done + (yes ? " allowed." : " refused.")); load();
  }

  function draw(v) {
    if (view && view.program !== v.program) dirty = false;       // another program: edits made for the old one must not follow along
    view = v;
    const used = v.rows.filter((r) => !r.means.startsWith("Not used")).length;
    $("s-pulse").textContent = v.paused ? (v.active ? "Testing " + v.active.name + ", but all" : "All") + " traffic is paused. Nothing is sent." :
      v.active ? "Testing " + v.active.name + ". " + used + " of " + v.rows.length + " scope entries are web hosts that Shrike can use." +
        (v.rules_read ? "" : " The rules are not confirmed, so the tools send nothing.") :
      v.defined ? "No program chosen, but your own additions count as scope." : "No scope is chosen.";
    $("s-switch").hidden = !(v.switch_note && !v.rules_read);
    $("s-switch").textContent = v.switch_note ? v.switch_note + (v.paused ? " Traffic is paused. Read the rules, save them, and then click Resume traffic at the top." : "") : "";
    $("s-active").hidden = !v.active;
    $("s-none").hidden = !!v.active;
    if (v.active) {
      $("s-name").textContent = v.active.name + " (" + plat(v.active.platform) + ")";
      const u = safeUrl(v.active.url), a = $("s-link");
      a.hidden = !u;
      if (u) a.href = u;
      const tb = $("s-rows");
      tb.replaceChildren();
      for (const r of v.rows) {
        const tr = el("tr"), unused = r.means.startsWith("Not used");
        tr.append(el("td", null, r.target), el("td", null, r.type), el("td", unused ? "unused" : null, r.means));
        tb.append(tr);
      }
      if (!v.rows.length) tb.append(el("tr")).append(el("td", "unused", "The radar has not read this program's scope yet. Update it in a while."));
    }
    if (!dirty) {
      $("s-read").checked = v.rules_read;
      $("s-marker").value = v.marker;
      $("s-rate").value = v.rate;
      $("s-per").value = v.pace_per || "program";
      $("s-strict").checked = !!v.strict;
      $("s-allow").value = (v.allow || []).join("\n");
      $("s-allow-box").hidden = !v.strict;
      $("s-include").value = v.include.join("\n");
      $("s-exclude").value = v.exclude.join("\n");
      $("s-pass").value = (v.passthrough || []).join("\n");
    }
    $("s-more-n").textContent = (v.passthrough || []).length ? String(v.passthrough.length) : "";
    $("s-dirty").hidden = !dirty;
    for (const c of document.querySelectorAll("#s-ai input")) c.checked = !!(v.ai || {})[c.dataset.ai];
    const by = v.rules_by, when = (t) => new Date(t * 1000).toLocaleString("en-GB", { dateStyle: "short", timeStyle: "short" });
    $("s-rulesby").hidden = !by;
    $("s-rulesby").textContent = by ? (by.ok ? "Summed up by an assistant and approved by you " : "Confirmed by an assistant ") + when(by.at) + ": " + by.summary : "";
    const log = (v.ai_log || []).slice().reverse();
    $("s-ailog").hidden = !log.length;
    $("s-ailist").replaceChildren(...log.map((x) => { const li = el("li"); li.append(el("span", "sub", when(x.at)), el("span", null, x.text)); return li; }));
    const asks = v.ai_ask || [];
    $("s-asks").hidden = !asks.length;
    const many = asks.filter((x) => x.kind !== "delete");              // what deletes is answered one by one
    $("s-askall").hidden = asks.length < 2 || !many.length;
    if (sure && sure !== many.map((x) => x.id).join()) sure = "";       // a new question came: it must be read first
    $("s-yesall").textContent = sure ? "Yes, allow these " + many.length : "Allow all " + many.length + (many.length < asks.length ? ", except deleting" : "");
    $("s-yesall").className = "btn " + (sure ? "live" : "quiet");
    $("s-asklist").replaceChildren(...asks.map((x) => {
      const li = el("li"), box = el("div", "actions");
      li.append(el("p", "asked", x.text));
      if (x.why) li.append(el("p", "note tight-note", "Reason: " + x.why));
      for (const [label, yes] of [["Allow", true], ["Refuse", false]]) {
        const b = el("button", "btn " + (yes ? "primary core" : "quiet"), label);
        b.addEventListener("click", async () => {
          try { draw(await api("/api/scope/answer", true, { id: x.id, yes })); toast(yes ? "Allowed." : "Refused."); }
          catch (e) { toast(e.message); load(); }
        });
        box.append(b);
      }
      li.append(box);
      return li;
    }));
    const bad = v.bad_include.concat(v.bad_exclude), b = $("s-bad");
    b.hidden = !bad.length;
    b.textContent = bad.length ? "These lines cannot be read as hosts and are not used: " + bad.join(", ") : "";
  }

  const load = () => api("/api/scope").then(draw).catch((e) => toast(e.message));

  async function search() {
    const q = $("s-q").value.trim(), ul = $("s-results");
    if (q.length < 2) { ul.hidden = true; return; }
    const data = await api("/api/programs?" + new URLSearchParams({ q, open: "1" }));
    ul.replaceChildren();
    for (const p of data.rows.slice(0, 40)) {
      const li = el("li");
      li.tabIndex = 0;
      li.append(el("span", null, p.name || p.pid), el("span", "sub", plat(p.platform) + ", " + p.scopes + " targets" + (p.bounty ? ", pays" : "")));
      const pick = async () => {
        try { dirty = false; draw(await api("/api/scope/activate?" + new URLSearchParams({ platform: p.platform, pid: p.pid }), true)); }
        catch (e) { return toast(e.message); }
        ul.hidden = true; $("s-q").value = "";
        toast("Program chosen, and traffic is paused. Read its rules and confirm them here.");
      };
      li.addEventListener("click", pick);
      li.addEventListener("keydown", (e) => { if (e.key === "Enter") pick(); });
      ul.append(li);
    }
    if (!data.rows.length) {
      const any = (await api("/api/programs?" + new URLSearchParams({ open: "" }))).total;
      ul.append(el("li", null, any ? "No open program matches." : "The program list is empty. Open Radar and click Check now to fill it."));
    }
    ul.hidden = false;
  }

  let deb;
  $("s-q").addEventListener("input", () => { clearTimeout(deb); deb = setTimeout(() => search().catch((e) => toast(e.message)), 200); });
  for (const id of ["s-read", "s-marker", "s-rate", "s-include", "s-exclude", "s-pass", "s-per", "s-strict", "s-allow"]) $(id).addEventListener("input", () => { dirty = true; $("s-dirty").hidden = false; $("s-allow-box").hidden = !$("s-strict").checked; });
  $("s-save").addEventListener("click", async () => {
    if (saving) return;
    saving = true;
    try {
      const pass = lines("s-pass");
      const v = await api("/api/scope", true, { program: view ? view.program : null, rules_read: $("s-read").checked, marker: $("s-marker").value, rate: $("s-rate").value, include: lines("s-include"), exclude: lines("s-exclude"), passthrough: pass, pace_per: $("s-per").value, strict: $("s-strict").checked, allow: lines("s-allow") });
      dirty = false;
      draw(v);
      toast(v.passthrough.length < new Set(pass).size ? "Saved, but some hosts past the proxy were not accepted. Write exact hosts, at most 20." : "The rules are saved.");
    } catch (e) { toast(e.message); load(); }
    saving = false;
  });
  $("s-ai").addEventListener("change", async (e) => {
    const c = e.target;
    try { draw(await api("/api/scope", true, { ai: { [c.dataset.ai]: c.checked } })); toast("Saved."); }
    catch (err) { c.checked = !c.checked; toast(err.message); }
  });
  $("s-clear").addEventListener("click", async () => { try { dirty = false; draw(await api("/api/scope/clear", true)); } catch (e) { toast(e.message); } });
  $("s-refresh").addEventListener("click", async () => {
    if (!view || !view.active) return;
    try { draw(await api("/api/scope/activate?" + new URLSearchParams({ platform: view.active.platform, pid: view.active.pid }), true)); toast("The scope is updated. Confirm the rules again."); }
    catch (e) { toast(e.message); }
  });
  let tdeb;
  $("s-test").addEventListener("input", () => {
    clearTimeout(tdeb);
    tdeb = setTimeout(async () => {
      const out = $("s-verdict"), text = $("s-test").value.trim();
      if (!text) { out.textContent = ""; return; }
      try {
        const r = await api("/api/scope/check?" + new URLSearchParams({ url: text }));
        out.className = "note " + (r.in_scope ? "good" : "bad");
        out.textContent = (r.host ? r.host + " is " + (r.in_scope ? "in scope. " : "out of scope. ") : "") + r.why;
      } catch (e) { out.textContent = e.message; }
    }, 200);
  });

  const enter = (v) => { if (v === "scope") load(); };
  $("s-yesall").addEventListener("click", () => answerAll(true));
  $("s-noall").addEventListener("click", () => answerAll(false));
  document.addEventListener("shrike:view", (e) => enter(e.detail));
  enter(currentView);
  setInterval(() => { if (currentView === "scope" && !saving && !$("s-ailog").open) load(); }, 5000);     // an assistant may change things or ask while you look
})();
