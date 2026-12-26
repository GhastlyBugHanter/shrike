// WebSocket repeater. Messages come from the target: text only.
"use strict";
(() => {
  let sid = "", seen = 0, timer = null;
  function add(m) {
    const li = el("li", m.out ? "out" : "in");
    li.append(el("span", "sub", (m.out ? "→ " : "← ") + new Date(m.ts * 1000).toLocaleTimeString("en-GB") + (m.text_msg ? "" : " (hex)") + "  "), document.createTextNode(m.text));
    $("wr-msgs").append(li);
  }
  async function poll() {
    if (!sid) return;
    try {
      const v = await api("/api/ws?" + new URLSearchParams({ id: sid, since: String(seen) }));
      for (const m of v.messages) { add(m); seen++; }
      if (v.messages.length) $("wr-msgs").scrollTop = $("wr-msgs").scrollHeight;
      $("wr-count").textContent = String(seen);
      $("wr-state").textContent = v.open ? "Connected. No. " + v.flow_id + " in the history." : (v.error || "Closed.");
      $("wr-send").disabled = !v.open;
      if (!v.open) { clearInterval(timer); timer = null; }
    } catch (e) { $("wr-state").textContent = e.message; }
  }
  $("wr-load").addEventListener("click", async () => {
    try {
      const d = await api("/api/ws/from-flow?id=" + encodeURIComponent($("wr-flow").value.trim()));
      $("wr-url").value = d.url; $("wr-headers").value = d.headers;
      $("wr-prev").replaceChildren(new Option(d.sent.length ? "Choose one of " + d.sent.length + " messages" : "No sent messages in that request", ""), ...d.sent.map((t, i) => new Option((i + 1) + ": " + t.slice(0, 90), t)));
      toast("Loaded. Check the headers before you connect.");
    } catch (e) { toast(e.message); }
  });
  $("wr-prev").addEventListener("input", () => { if ($("wr-prev").value) $("wr-text").value = $("wr-prev").value; });
  $("wr-connect").addEventListener("click", async () => {
    if (sid) { try { await api("/api/ws/close", true, { id: sid }); } catch (e) {} }
    $("wr-msgs").replaceChildren(); seen = 0; $("wr-state").textContent = "Connecting.";
    try {
      const v = await api("/api/ws/connect", true, { url: $("wr-url").value, headers: $("wr-headers").value });
      sid = v.id;
      clearInterval(timer); timer = setInterval(poll, 700); poll();
    } catch (e) { sid = ""; $("wr-state").textContent = e.message; }
  });
  $("wr-close").addEventListener("click", async () => { if (!sid) return; try { await api("/api/ws/close", true, { id: sid }); poll(); } catch (e) { toast(e.message); } });
  $("wr-send").addEventListener("click", async () => {
    if (!sid) return toast("Connect first.");
    try { await api("/api/ws/send", true, { id: sid, text: $("wr-text").value, binary: $("wr-bin").checked }); poll(); } catch (e) { toast(e.message); }
  });
  $("wr-text").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) $("wr-send").click(); });
})();
