// What waits for your answer: red numbers in the menu, a number in the window's title, and a desktop notice if you want it.
"use strict";
(() => {
  const KEY = "shrike-notify", store = { get: () => { try { return localStorage.getItem(KEY) === "1"; } catch (e) { return false; } }, set: (v) => { try { localStorage.setItem(KEY, v ? "1" : "0"); } catch (e) { /* storage may be off */ } } };
  let before = null, shown = null;

  function mark(kind, view, n) {
    for (const b of document.querySelectorAll(kind + '[data-view="' + view + '"]')) {
      if (n) { b.dataset.badge = String(n); b.setAttribute("aria-description", n + " waiting for your answer"); } else { delete b.dataset.badge; b.removeAttribute("aria-description"); }
    }
  }
  function draw(w) {
    mark(".tool", "scope", w.scope); mark(".tool", "proxy", w.intercept); mark(".tool", "chat", w.chat + w.agents);
    mark(".part", "chat", w.chat); mark(".part", "mcp", w.agents);
  }
  const on = () => store.get() && "Notification" in window && Notification.permission === "granted";
  function drawSwitch() { $("mc-notify").checked = on(); }

  async function tick() {
    let s;
    try { s = await api("/api/status"); } catch (e) { return; }
    const w = { scope: s.asks || 0, agents: s.agents || 0, chat: s.chat_asks || 0, intercept: (s.intercept || {}).waiting || 0 }, all = w.scope + w.agents + w.chat;
    draw(w);
    document.body.dataset.waiting = all ? String(all) : "";
    const more = before && (w.scope > before.scope || w.agents > before.agents || w.chat > before.chat);
    if (more && on() && (document.hidden || !document.hasFocus())) {
      if (shown) shown.close();
      // No details: a notice can show on a locked or shared screen.
      shown = new Notification("Shrike needs your answer", { body: all === 1 ? "One question is waiting." : all + " questions are waiting.", icon: "logo.png", tag: "shrike-ask-" + location.port });
      shown.onclick = () => { window.focus(); show(w.scope ? "scope" : w.agents ? "mcp" : "chat"); shown.close(); };
    }
    if (!all && shown) { shown.close(); shown = null; }
    before = w;
  }
  $("mc-notify").addEventListener("change", async (e) => {
    if (e.target.checked) {
      const said = "Notification" in window ? await Notification.requestPermission() : "denied";
      store.set(said === "granted");
      toast(said === "granted" ? "You get a notice when something waits." : "The browser does not allow notices from Shrike. Change it in the browser's settings for this address.");
    } else { store.set(false); toast("No more notices."); }
    drawSwitch();
  });
  document.addEventListener("shrike:view", tick);
  drawSwitch(); tick();
  try { new Worker("ticker.js").onmessage = tick; } catch (e) { setInterval(tick, 3000); }
})();
