// Function list: what the stored scripts name, what has been called, and the recorded sensitive changes. Reads only.
"use strict";
(() => {
  const KIND = { action: "Server function", mutation: "GraphQL change", query: "GraphQL query", subscription: "GraphQL stream", path: "API address", route: "Page with parameter" };
  const openFlow = (id) => { if (!id) return; history.replaceState(null, "", "#proxy/" + id); show("proxy"); };
  const clickable = (node, fn) => { node.tabIndex = 0; node.addEventListener("click", fn); node.addEventListener("keydown", (e) => { if (e.key === "Enter") fn(); }); };
  const statuses = (list) => { const td = el("td"); for (const s of list) td.append(el("span", "s" + String(s).charAt(0), s + " ")); return td; };
  let data = null, again = null;

  function drawSensitive() {
    const tb = $("sf-srows");
    tb.replaceChildren();
    for (const r of data.sensitive) {
      const tr = el("tr"), proof = el("td", "small");
      if (r.proof.length) proof.textContent = r.proof.join(", ");
      else proof.append(el("span", "lv lv-medium", "none"));
      tr.append(el("td", null, r.topics.join(", ")), el("td", "path", r.label), el("td", "small", r.via + (r.via === "address" ? "" : " via " + r.where)),
        el("td", "small", r.host), el("td", "m", r.method), proof, statuses(r.statuses), el("td", "r", String(r.count)));
      clickable(tr, () => openFlow(r.last));
      tb.append(tr);
    }
    $("sf-scount").textContent = data.sensitive.length ? String(data.sensitive.length) : "";
    $("sf-sempty").hidden = data.sensitive.length > 0;
  }

  function drawCompare() {
    const box = $("sf-compare");
    box.replaceChildren();
    for (const c of data.compare || []) {
      const wrap = el("div", "cmp");
      for (const [title, list] of [["Sent a password or code", c.with], ["Sent nothing like that", c.without]]) {
        const col = el("div");
        col.append(el("h3", null, title));
        const ul = el("ul", "reclist short");
        for (const r of list) {
          const li = el("li");
          li.append(el("span", null, r.method + " " + r.label), el("span", "sub", r.host + (r.proof.length ? ", " + r.proof.join(", ") : "")));
          clickable(li, () => openFlow(r.last));
          ul.append(li);
        }
        col.append(ul); wrap.append(col);
      }
      box.append(el("p", "cmp-t", c.topic), wrap);
    }
    $("sf-ccount").textContent = (data.compare || []).length ? String(data.compare.length) : "";
    $("sf-cempty").hidden = (data.compare || []).length > 0;
  }

  function drawItems() {
    const tb = $("sf-rows"), q = $("sf-q").value.trim().toLowerCase(), kind = $("sf-kind").value;
    const onlyNew = $("sf-new").checked, onlyFresh = $("sf-fresh").checked, onlyUncalled = $("sf-uncalled").checked;
    const list = data.items.filter((it) => (!kind || it.kind === kind) && (!onlyNew || it.new) && (!onlyFresh || it.fresh) && (!onlyUncalled || !it.called) &&
      (!q || (it.name + " " + it.value + " " + it.host).toLowerCase().includes(q)));
    tb.replaceChildren();
    for (const it of list.slice(0, 1500)) {
      const tr = el("tr"), name = el("td", "path", it.name || it.value), called = el("td", "r");
      if (it.fresh && !it.new) name.prepend(el("span", "lv lv-info", "added"), " ");
      if (it.new) name.prepend(el("span", "lv lv-medium", "new"), " ");
      if (it.called) called.textContent = String(it.called);
      else called.append(el("span", "lv lv-low", "never"));
      tr.append(el("td", "small", KIND[it.kind] || it.kind), name, el("td", "small", it.name ? it.value : ""), el("td", "small", it.host), el("td", "small", it.first_seen ? day(it.first_seen) : ""), called, statuses(it.statuses));
      clickable(tr, () => openFlow(it.last || it.source));
      tb.append(tr);
    }
    $("sf-count").textContent = list.length + (list.length > 1500 ? " (showing 1500)" : "");
    $("sf-empty").hidden = data.items.length > 0;
  }

  function draw() {
    const base = data.baseline ? "Last marked as seen " + day(data.baseline) + "." : "";
    $("sf-pulse").textContent = data.program + ": " + data.items.length + " names in " + data.scripts + (data.scripts === 1 ? " script. " : " scripts. ") +
      data.uncalled + " never called" + (data.baseline ? ", " + data.new + " new since seen" : "") + ", " + data.fresh + " added later. " + base + " Nothing is sent.";
    drawCompare();
    drawSensitive();
    drawItems();
  }

  async function load() {
    const b = $("sf-go");
    b.disabled = true;
    clearTimeout(again);
    try {
      data = await api("/api/surface"); draw();
      if (data.error) toast(data.error);
      if (data.building) {
        $("sf-pulse").textContent = "Reading the scripts" + (data.building.total ? ", " + data.building.done + " of " + data.building.total : "") + ". You can work on another page meanwhile." + (data.items.length ? " The list below is from last time." : "");
        if (currentView === "surface") again = setTimeout(load, 1500);
      }
    } catch (e) { toast(e.message); }
    b.disabled = false;
  }

  $("sf-go").addEventListener("click", load);
  $("sf-seen").addEventListener("click", async () => {
    try { data = await api("/api/surface/seen", true, {}); draw(); toast("Everything in the list now counts as seen. Names in later scripts are marked as new."); }
    catch (e) { toast(e.message); }
  });
  for (const id of ["sf-q", "sf-kind", "sf-new", "sf-fresh", "sf-uncalled"]) $(id).addEventListener("input", () => { if (data) drawItems(); });

  document.addEventListener("shrike:view", (e) => { if (e.detail === "surface") load(); });
  if (currentView === "surface") load();
})();
