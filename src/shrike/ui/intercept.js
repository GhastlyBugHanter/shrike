// Stop and edit, in the Proxy view. Held traffic comes from the target, so it is only written as text.
"use strict";
(() => {
  let data = null, picked = null, typing = false, pickedRaw = "", timer = null, busy = false;
  const KIND = { request: "Request", response: "Response" };

  function pick(item) {
    picked = item ? item.id : null;
    pickedRaw = item ? item.raw : "";
    $("ic-raw").value = pickedRaw;
    $("ic-raw").readOnly = !!item && !item.editable;
    $("ic-what").textContent = item ? KIND[item.kind] + " to " + item.host + (item.kind === "response" ? " (status " + item.status + ")" : "") +
      (item.editable ? "" : ", the content cannot be edited here") : "Choose a held request";
    $("ic-state").textContent = "";
    for (const tr of $("ic-rows").children) tr.classList.toggle("sel", Number(tr.dataset.id) === picked);
  }

  function draw() {
    if (!data) return;
    const st = data.settings, items = data.items;
    if (!typing) { $("ic-methods").value = st.methods; $("ic-path").value = st.path; }     // what you typed stays until it is saved
    $("ic-filter").classList.toggle("primary", typing);
    $("ic-on").checked = st.on;
    $("ic-resp").checked = st.responses;
    $("ic-count").textContent = items.length ? items.length + " waiting" : "";
    $("ic-box").hidden = !items.length;
    const tb = $("ic-rows");
    tb.replaceChildren();
    for (const i of items) {
      const tr = el("tr");
      tr.dataset.id = i.id;
      tr.tabIndex = 0;
      if (i.id === picked) tr.className = "sel";
      tr.title = i.method + " " + i.host + i.path;
      tr.append(el("td", "dim", KIND[i.kind]), el("td", "m", i.method), el("td", "host", i.host), el("td", "path", i.path), el("td", "r dim", i.age + " s"));
      tr.addEventListener("click", () => pick(i));
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") pick(i); });
      tb.append(tr);
    }
    if (picked !== null && !items.some((i) => i.id === picked)) pick(null);
    if (picked === null && items.length) pick(items[0]);
    $("ic-note").textContent = !st.on
      ? "Off. Traffic passes straight through. Turn it on to hold requests to hosts in scope before they are sent."
      : "On. Holds " + (st.methods ? st.methods : "every method") + (st.path ? " where the path contains \"" + st.path + "\"" : "") +
        (st.responses ? ", requests and responses" : ", requests only") + ", to hosts in scope. Anything that waits longer than " + st.timeout +
        " s is sent unchanged.";
    if (typing) $("ic-note").textContent = "The filter is changed but not saved. " + $("ic-note").textContent;
  }

  async function load() { data = await api("/api/intercept"); draw(); }
  const run = () => load().catch((e) => toast(e.message));

  async function decide(action, edited) {
    if (picked === null || busy) return;
    busy = true;
    const raw = edited ? $("ic-raw").value : null;
    try {
      data = await api("/api/intercept/decide", true, { id: picked, action, raw });
      $("ic-state").textContent = "";
      picked = null;
      draw();
    } catch (e) { $("ic-state").textContent = e.message; }
    busy = false;
  }
  async function setting(payload, msg) {
    try { data = await api("/api/intercept/settings", true, payload); draw(); if (msg) toast(msg); } catch (e) { toast(e.message); run(); }
  }

  const filter = () => { typing = false; return { methods: $("ic-methods").value, path: $("ic-path").value }; };
  for (const id of ["ic-methods", "ic-path"]) {
    $(id).addEventListener("input", () => { typing = true; draw(); });
    $(id).addEventListener("keydown", (e) => { if (e.key === "Enter") setting(filter(), "Filter saved."); });
  }
  $("ic-on").addEventListener("change", () => setting(Object.assign({ on: $("ic-on").checked }, filter()),
    $("ic-on").checked ? "Intercept is on for hosts in scope." : "Off. Everything that was waiting was sent unchanged."));
  $("ic-resp").addEventListener("change", () => setting({ responses: $("ic-resp").checked }));
  $("ic-filter").addEventListener("click", () => setting(filter(), "Filter saved."));
  $("ic-all").addEventListener("click", async () => { try { data = await api("/api/intercept/release", true); picked = null; draw(); } catch (e) { toast(e.message); } });
  $("ic-send").addEventListener("click", () => decide("forward", true));
  $("ic-orig").addEventListener("click", () => decide("forward", false));
  $("ic-drop").addEventListener("click", () => decide("drop", false));
  $("ic-raw").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); decide("forward", true); } });

  function enter(view) {
    clearInterval(timer);
    if (view !== "proxy") return;
    run();
    timer = setInterval(run, 1000);
  }
  document.addEventListener("shrike:view", (e) => enter(e.detail));
  if (typeof currentView !== "undefined" && currentView === "proxy") enter("proxy");
})();
