// Callback view. Everything in the log comes from the internet: text only.
"use strict";
(() => {
  let data = null, timer = null;
  function draw() {
    const st = data.state;
    $("cb-setup").hidden = data.cloudflared;
    if (!data.cloudflared) $("cb-setup").textContent = "cloudflared is missing. Download it from Cloudflare's official GitHub page (github.com/cloudflare/cloudflared, under Releases; on Windows cloudflared-windows-amd64.exe). Name it cloudflared.exe and put it in " + data.tools + ". No account is needed.";
    $("cb-pulse").textContent = !st.listener ? (st.error || "The listener is not running.")
      : st.url ? "The tunnel is up: " + st.url + "."
      : st.tunnel ? "The tunnel is starting." : "The listener runs locally on port " + st.port + ". Start the tunnel to get a public address.";
    $("cb-start").disabled = st.tunnel || !data.cloudflared;
    $("cb-stop").disabled = !st.tunnel;
    $("cb-tlog").textContent = (st.log || []).join("\n") || "No tunnel is running.";
    const ul = $("cb-tokens");
    ul.replaceChildren();
    for (const t of data.tokens) {
      const url = (st.url || "https://(start the tunnel)") + "/c/" + t.token;
      const li = el("li", t.hits ? "in" : null);
      li.append(el("span", null, t.label + "  " + url), el("span", "sub", t.hits ? t.hits + (t.hits === 1 ? " hit" : " hits") : "no hits"));
      li.title = "Click to copy";
      li.addEventListener("click", async () => { if (!st.url) return toast("Start the tunnel first."); try { await navigator.clipboard.writeText(url); toast("Copied: " + url); } catch (e) { toast(url); } });
      ul.append(li);
    }
    if (!data.tokens.length) ul.append(el("li", "seen", "No addresses yet."));
    const sel = $("cb-rtok"), keep = sel.value;
    sel.replaceChildren(...data.tokens.map((t) => new Option(t.label + "  /c/" + t.token + (data.responses[t.token] ? "  (own answer)" : ""), t.token)));
    if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;
    $("cb-rsave").disabled = $("cb-rdel").disabled = !data.tokens.length;
    $("cb-none").hidden = data.log.length > 0;
    const tb = $("cb-log");
    tb.replaceChildren();
    for (const r of data.log) {
      const ua = (r.headers.find((h) => h[0].toLowerCase() === "user-agent") || [, ""])[1];
      const tr = el("tr");
      tr.append(el("td", "small", when(r.ts)), el("td", "small", r.label || (r.token ? r.token : "(no code)")), el("td", "m", r.method), el("td", "path", r.path), el("td", "small", r.ip), el("td", "small", ua.slice(0, 120)));
      tr.tabIndex = 0;
      tr.addEventListener("click", () => { const d = $("cb-detail"); d.hidden = false; d.textContent = r.method + " " + r.path + "\n" + r.headers.map((h) => h[0] + ": " + h[1]).join("\n") + "\n\n" + r.body; });
      tb.append(tr);
    }
    $("cb-count").textContent = String(data.log.length);
  }
  async function call(path, payload) { try { data = await api(path, true, payload || {}); draw(); return true; } catch (e) { toast(e.message); return false; } }
  async function load() { data = await api("/api/callback"); draw(); }
  $("cb-start").addEventListener("click", () => call("/api/callback/start"));
  $("cb-stop").addEventListener("click", () => call("/api/callback/stop"));
  $("cb-clear").addEventListener("click", () => call("/api/callback/clear"));
  $("cb-new").addEventListener("click", async () => { await call("/api/callback/token", { label: $("cb-label").value }); $("cb-label").value = ""; });
  $("cb-rsave").addEventListener("click", async () => {
    if (!$("cb-rbody").value) return toast("Write the answer first. To go back to ok, click Remove answer.");
    if (await call("/api/callback/response", { token: $("cb-rtok").value, status: Number($("cb-rstatus").value) || 200, ctype: $("cb-rtype").value, body: $("cb-rbody").value })) toast("The address now gives this answer.");
  });
  $("cb-rdel").addEventListener("click", async () => { if (await call("/api/callback/response", { token: $("cb-rtok").value, body: "" })) toast("The address answers ok again."); });
  document.addEventListener("shrike:view", (e) => { clearInterval(timer); if (e.detail === "callback") { load().catch((x) => toast(x.message)); timer = setInterval(() => load().catch(() => {}), 2000); } });
  if (typeof currentView !== "undefined" && currentView === "callback") load().catch(() => {});
})();
