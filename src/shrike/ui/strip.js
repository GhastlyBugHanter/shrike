// The status strip at the top: what is live right now, and the pause switch, on every view.
"use strict";
(() => {
  const size = (n) => (n == null ? "" : n < 1048576 ? Math.max(1, Math.round(n / 1024)) + " kB" : n < 1073741824 ? Math.round(n / 1048576) + " MB" : (n / 1073741824).toFixed(1) + " GB");
  const led = (id, cls) => { $(id).className = "led " + cls; };
  let paused = false, waitingSince = 0;
  async function tick() {
    let s;
    try { s = await api("/api/status"); } catch (e) { led("st-proxy-led", "bad"); $("st-proxy").textContent = "not answering"; return; }
    paused = !!s.paused;
    $("st-session").textContent = s.session || "Main";
    const waits = (s.asks || 0) + (s.agents || 0) + (s.chat_asks || 0);
    document.title = (waits ? "(" + waits + ") " : "") + (s.session ? s.session + " · " : "") + (s.scope ? s.scope + " · " : "") + "Shrike";
    $("st-strict-box").hidden = !s.strict;
    $("st-ask-box").hidden = !s.asks;
    $("st-ask").textContent = s.asks === 1 ? "1 question" : s.asks + " questions";
    $("st-agent-box").hidden = !s.agents;
    $("st-agent").textContent = s.agents === 1 ? "1 agent waits" : s.agents + " agents wait";
    $("st-yolo-box").hidden = !s.yolo;
    const j = s.job && s.job.kind !== "preview" ? s.job : null;
    $("st-job-box").hidden = !j;
    if (j) $("st-job").textContent = (j.kind === "surface" ? "Building the function list" : j.step || "Working") + (j.total ? " " + Math.floor(100 * j.done / j.total) + "%" : "");
    $("st-scope").textContent = s.scope || "none chosen";
    led("st-scope-led", s.scope ? (s.rules_read ? "on" : "warn") : "off");
    $("st-scope").title = s.scope && !s.rules_read ? "The rules are not confirmed yet, so the tools send nothing." : "";
    const p = s.proxy || {};
    if (p.listening || !p.on) waitingSince = 0; else if (!waitingSince) waitingSince = Date.now();
    const starting = p.starting || waitingSince && !p.error && Date.now() - waitingSince < 5000;     // it needs a few seconds after start
    $("st-proxy").textContent = paused ? "paused" : p.listening ? "127.0.0.1:" + (s.port || "") : starting ? "starting" : p.on ? "not listening" : "off";
    led("st-proxy-led", paused || starting ? "warn" : p.listening ? "on" : p.on ? "bad" : "off");
    $("st-rate").textContent = s.rate ? s.rate + " per second" + (s.pace_per === "host" ? " and host" : "") : "";
    $("st-rate").parentElement.hidden = !s.rate;
    const pass = s.passthrough || [];
    $("st-pass").textContent = pass.length ? pass.length + " host" + (pass.length > 1 ? "s" : "") : "";
    $("st-pass-box").title = pass.length ? pass.join(", ") : (s.pass_note || "");
    $("st-pass-box").hidden = !pass.length;
    const ic = s.intercept || {};
    $("st-icpt").textContent = ic.on ? (ic.waiting ? ic.waiting + " waiting" : "on") : "off";
    $("st-icpt-box").hidden = !ic.on;
    led("st-icpt-led", ic.waiting ? "bad" : ic.on ? "warn" : "off");
    $("st-hist").textContent = (s.history_bytes != null ? size(s.history_bytes) + ", " : "") + s.flows + " requests";
    const b = $("st-pause");
    b.textContent = paused ? "Resume traffic" : "Pause all traffic";
    document.body.dataset.eye = paused ? "shut" : "open";
    $("brand").title = paused ? "Paused. Click Resume traffic to open the eye." : "";
    b.className = "btn " + (paused ? "live" : "danger");
  }
  $("st-pause").addEventListener("click", async () => {
    try { await api("/api/scope", true, { paused: !paused }); toast(paused ? "Traffic is flowing again." : "All traffic is paused."); tick(); document.dispatchEvent(new CustomEvent("shrike:view", { detail: currentView })); }
    catch (e) { toast(e.message); }
  });
  for (const [id, view] of [["st-session", "sessions"], ["st-scope", "scope"], ["st-ask", "scope"], ["st-agent", "mcp"], ["st-proxy", "proxy"], ["st-icpt", "proxy"]]) {
    const box = $(id).parentElement;
    box.tabIndex = 0; box.setAttribute("role", "link");
    const go = () => show(view);
    box.addEventListener("click", go);
    box.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  }
  for (const e of ["click", "keydown"]) $("st-yolo-box").addEventListener(e, (x) => { if (e === "click" || x.key === "Enter") show("mcp"); });
  $("st-yolo-box").tabIndex = 0; $("st-yolo-box").setAttribute("role", "link");
  document.addEventListener("shrike:tick", tick);
  tick();
  setInterval(tick, 3000);
})();
