// DOM monitor: what the agent in the test browser has seen. Page data comes from the target, so it is only
// ever written with textContent.
"use strict";
(() => {
  let data = null, timer = null, picked = null;
  const t = when, en = (word) => OLD_WORDS[word] || word;      // en: words in older logs
  const clickable = (node, fn) => { node.tabIndex = 0; node.addEventListener("click", fn); node.addEventListener("keydown", (e) => { if (e.key === "Enter") fn(); }); };
  const KIND = { msg_in: "Message in", sink: "Sink", source: "Source" };

  function check(l) {
    if (l.native) return ["lv lv-info", "unknown (built in or bound)"];
    if (l.origin_check) return ["lv lv-info", "checks origin"];
    if (l.source_check) return ["lv lv-low", "only source"];
    return ["lv lv-medium", "none visible"];
  }
  function detail(title, text) { $("dw-dtitle").textContent = title; $("dw-detail").textContent = text; }

  let typing = false;
  function draw() {
    if (!data) return;
    const st = data.settings;
    $("dw-on").checked = !!st.enabled;
    if (!typing) $("dw-canary").value = st.canary;      // what you typed stays until it is saved
    const sel = $("dw-origin"), keep = sel.value;
    sel.replaceChildren(new Option("All origins", ""), ...data.origins.map((o) => new Option(o, o)));
    if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;

    const lb = $("dw-listeners");
    lb.replaceChildren();
    for (const l of data.listeners) {
      const [cls, label] = check(l), tr = el("tr");
      tr.append(el("td", cls, label), el("td", "small", l.origin), el("td", "small", l.how), el("td", "path", ((l.at || "").split(" | ")[0] || "-").replace(/^at\s+/, "")), el("td", "r", String(l.hits)));
      clickable(tr, () => detail("Listener on " + l.origin + " (" + l.len + " characters)",
        "Page: " + l.page + "\nAdded with: " + l.how + "\nWhere: " + (l.at || "-") + "\nChecks origin: " + (l.origin_check ? "yes" : "no") +
        "   checks source: " + (l.source_check ? "yes" : "no") + "\nFirst seen " + t(l.first_ts) + ", last " + t(l.last_ts) + "\n\n" + l.src));
      lb.append(tr);
    }
    $("dw-lempty").hidden = data.listeners.length > 0;
    const bad = data.listeners.filter((l) => !l.native && !l.origin_check).length;
    $("dw-lcount").textContent = data.listeners.length + (bad ? " (" + bad + " without a visible origin check)" : "");

    const only = $("dw-only").checked, msgs = $("dw-msgs").checked;
    const evs = data.events.filter((e) => (!only || e.canary || e.detail.js_url) && (msgs || e.kind !== "msg_in"));
    const eb = $("dw-events");
    eb.replaceChildren();
    for (const e of evs.slice(0, 500)) {
      const d = e.detail, tr = el("tr");
      let what = "";
      if (e.kind === "msg_in") what = "from " + d.from + " (" + en(d.via) + "): " + d.data;
      else if (e.kind === "sink") what = d.sink + " = " + d.value;
      else if (e.kind === "source") what = d.source + " = " + d.value;
      const kcls = e.canary || d.js_url ? "lv lv-medium" : "lv lv-info";
      tr.append(el("td", "small", t(e.ts)), el("td", kcls, (KIND[e.kind] || e.kind) + (e.canary ? " ★" : d.js_url ? " js:" : "")), el("td", "small", e.origin + (e.top ? "" : " (frame)")), el("td", "path", what.slice(0, 300)), el("td", "r", String(e.hits)));
      clickable(tr, () => detail((KIND[e.kind] || e.kind) + " on " + e.origin, "Page: " + e.page + "\nIn a frame: " + (e.top ? "no" : "yes") + "\n\n" + JSON.stringify(d, null, 2)));
      eb.append(tr);
    }
    $("dw-eempty").hidden = evs.length > 0;
    const hits = data.events.filter((e) => e.canary).length;
    $("dw-ecount").textContent = evs.length + (hits ? " (" + hits + " with the canary)" : "");

    const pl = $("dw-pages");
    pl.replaceChildren();
    for (const p of data.pages) {
      const li = el("li", /^active/.test(en(p.status)) ? "in" : /^block/.test(en(p.status)) ? null : "seen");
      li.append(el("span", null, p.page), el("span", "sub", en(p.status) + (p.note ? " - " + p.note : "")));
      pl.append(li);
    }
    $("dw-pcount").textContent = String(data.pages.length);
    $("dw-pulse").textContent = st.enabled
      ? "On. Put the canary " + st.canary + " in addresses, form fields and messages, and see where it ends up."
      : "Off. No pages are changed. Turn it on and reload the page in the test browser.";
  }
  async function load() { data = await api("/api/dom?origin=" + encodeURIComponent($("dw-origin").value)); draw(); }
  const run = () => load().catch((e) => toast(e.message));

  $("dw-on").addEventListener("change", async () => {
    try { await api("/api/dom/settings", true, { enabled: $("dw-on").checked }); toast($("dw-on").checked ? "The DOM monitor is on. Reload the page in the test browser." : "The DOM monitor is off. Reload the page to remove the agent."); run(); }
    catch (e) { toast(e.message); }
  });
  $("dw-canary").addEventListener("input", () => { typing = true; });
  $("dw-save").addEventListener("click", async () => {
    try { await api("/api/dom/settings", true, { canary: $("dw-canary").value.trim() }); typing = false; toast("The canary is saved. Reload the page."); run(); } catch (e) { toast(e.message); }
  });
  $("dw-clear").addEventListener("click", async () => { try { await api("/api/dom/clear", true); detail("Details", ""); run(); } catch (e) { toast(e.message); } });
  for (const id of ["dw-origin", "dw-only", "dw-msgs"]) $(id).addEventListener("input", () => (id === "dw-origin" ? run() : draw()));

  function enter(view) {
    clearInterval(timer);
    if (view !== "dom") return;
    run();
    timer = setInterval(run, 3000);
  }
  document.addEventListener("shrike:view", (e) => enter(e.detail));
  if (typeof currentView !== "undefined" && currentView === "dom") enter("dom");
})();
