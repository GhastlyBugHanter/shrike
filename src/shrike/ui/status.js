// The status line at the bottom: one sentence on what Shrike is doing, activity marks in the menu, shortcuts and Close.
"use strict";
(() => {
  const ORDER = ["radar", "proxy", "scope", "repeater", "accounts", "fuzzer", "workspace", "map", "passive", "recon"];     // Alt+0 to Alt+9
  const store = { get: (k, d) => { try { const v = localStorage.getItem(k); return v == null ? d : v; } catch (e) { return d; } },
                  set: (k, v) => { try { localStorage.setItem(k, v); } catch (e) { /* storage may be off */ } } };

  function say(mood, text) {
    if ($("status").dataset.mood !== mood) $("status").dataset.mood = mood;
    if ($("say").textContent !== text) $("say").textContent = text;       // only on change, so a screen reader is not told twice
  }
  function mark(view, badge, busy) {
    const b = document.querySelector('.tool[data-view="' + view + '"]');
    if (!b) return;
    if (badge) b.dataset.badge = badge; else delete b.dataset.badge;
    if (busy && !badge) b.dataset.busy = "1"; else delete b.dataset.busy;
  }

  async function tick() {
    let s;
    try { s = await api("/api/status"); }
    catch (e) { return say("trouble", /not connected/.test(e.message) ? e.message : "Shrike is not answering. Is the window it was started from closed?"); }
    $("stale").hidden = !s.stale;

    const onRadar = currentView === "radar", seen = Number(store.get("shrike-alerts-seen", "-1"));
    if (seen < 0 || onRadar) store.set("shrike-alerts-seen", String(s.radar.alerts));
    const fresh = seen < 0 || onRadar ? 0 : Math.max(0, s.radar.alerts - seen), onAb = currentView === "accounts";
    mark("radar", fresh ? String(fresh) : "", s.radar.running);
    mark("fuzzer", "", s.fuzzer.running);
    mark("accounts", s.ab.hits && !s.ab.running && !onAb ? String(s.ab.hits) : "", s.ab.running);

    if (s.paused) return say("paused", "Eye shut. All traffic is paused until you resume.");
    if (s.proxy.on && !s.proxy.listening) {
      return s.proxy.starting ? say("work", "The proxy is starting. The first time can take a minute.") : say("trouble", "The proxy is not listening. See the Proxy page.");
    }
    if (fresh) return say("alert", fresh === 1 ? "One new alert on the radar." : fresh + " new alerts on the radar.");
    if (s.fuzzer.running) return say("work", "Fuzzer: " + s.fuzzer.done + " of " + s.fuzzer.total + ".");
    if (s.ab.running) return say("work", "A/B test: " + s.ab.done + " of " + s.ab.total + ".");
    if (s.ab.hits && !onAb) return say("alert", s.ab.hits + (s.ab.hits === 1 ? " result" : " results") + " to check under Access tests.");
    if (s.fuzzer.error) return say("idle", "The fuzzer stopped. The reason is on the Fuzzer page.");
    if (s.radar.running) return say("work", "The radar is reading the program lists.");
    if (!s.scope) return say("idle", "No scope chosen. All traffic is saved, and the tools send nothing.");
    if (!s.rules_read) return say("idle", "The rules for " + s.scope + " are not confirmed yet, so the tools send nothing.");
    say("idle", "Watching " + s.scope + ".");
  }

  document.addEventListener("keydown", (e) => {
    if (!e.altKey || e.ctrlKey || e.metaKey || !/^[0-9]$/.test(e.key)) return;
    e.preventDefault();
    show(ORDER[Number(e.key)]);
  });
  document.addEventListener("shrike:view", tick);

  api("/api/shortcut").then((s) => { $("shortcut").hidden = !s.can || s.have.length > 0; }).catch(() => {});
  $("shortcut").addEventListener("click", async () => {
    $("shortcut").disabled = true;
    try { const s = await api("/api/shortcut", true, {}); $("shortcut").hidden = true; toast(s.have.length > 1 ? "Shrike is on your desktop and in the Start menu." : "Shrike is in the menu of programs."); }
    catch (e) { toast(e.message); }
    $("shortcut").disabled = false;
  });

  let closed = false;
  $("quit").addEventListener("click", async () => {
    try { await api("/api/quit", true); } catch (e) { return toast(e.message); }
    closed = true;
    document.body.dataset.eye = "shut";
    $("brand").title = "Shrike is closed.";
    $("closed").hidden = false; $("parts").hidden = true;
    for (const v of document.querySelectorAll(".view")) v.hidden = true;
    say("idle", "Shrike is closed.");
  });

  tick();
  setInterval(() => { if (!closed) tick(); }, 3000);
})();
