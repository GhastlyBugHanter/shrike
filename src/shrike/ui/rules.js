// Rewrite rules, in the Proxy view.
"use strict";
(() => {
  let data = null;
  function draw() {
    const sel = $("ru-where");
    if (!sel.options.length) sel.replaceChildren(...Object.entries(data.where).map(([k, v]) => new Option(v, k)));
    const tb = $("ru-rows");
    tb.replaceChildren();
    for (const r of data.rules) {
      const tr = el("tr"), on = el("input");
      on.type = "checkbox"; on.checked = r.on; on.setAttribute("aria-label", "Rule on");
      on.addEventListener("change", () => call("/api/rules/toggle", { id: r.id, on: on.checked }));
      const del = el("button", "btn quiet", "Delete");
      del.addEventListener("click", () => call("/api/rules/delete", { id: r.id }));
      const tdOn = el("td"); tdOn.append(on);
      const tdDel = el("td"); tdDel.append(del);
      tr.append(tdOn, el("td", "small", data.where[r.where] || r.where), el("td", "path", (r.regex ? "regex: " : "") + (r.match || "(add)")),
        el("td", "path", r.replace || "(remove)"), el("td", "small", (r.host || "all in scope") + (r.note ? ". " + r.note : "")), el("td", "r", String(r.hits || 0)), tdDel);
      tb.append(tr);
    }
    $("ru-count").textContent = data.rules.length ? data.rules.filter((r) => r.on).length + " of " + data.rules.length + " on" : "";
  }
  async function call(path, payload) { try { data = await api(path, true, payload); draw(); } catch (e) { toast(e.message); } }
  async function load() { data = await api("/api/rules"); draw(); }
  $("ru-add").addEventListener("click", async () => {
    await call("/api/rules/save", { where: $("ru-where").value, match: $("ru-match").value, replace: $("ru-replace").value, host: $("ru-host").value, regex: $("ru-regex").checked });
    if (data && data.rules.length) { $("ru-match").value = ""; $("ru-replace").value = ""; }
  });
  let timer = null;
  document.addEventListener("shrike:view", (e) => { clearInterval(timer); if (e.detail === "proxy") { load().catch((x) => toast(x.message)); timer = setInterval(() => load().catch(() => {}), 4000); } });
  if (typeof currentView !== "undefined" && currentView === "proxy") load().catch((x) => toast(x.message));
})();
