// The MCP page: how to connect an assistant, and what it may do.
"use strict";
(() => {
  let data = null, shape = "json";
  const HOW = {
    json: ["Open the assistant's MCP settings file. In Claude Desktop: Settings, Developer, Edit Config.", "Paste the text below. If the file already has mcpServers, add only the shrike part inside it.", "Save, and close and open the assistant completely."],
    code: ["Open a terminal.", "Paste the command below and press Enter.", "Start Claude Code and write /mcp. Shrike should be in the list."],
    yaml: ["Open the assistant's settings file, and make a copy of it first.", "Paste the text below. If the file already has mcp_servers, add only the shrike part under it. The spaces matter.", "Save, and restart the assistant."],
  };
  const KIND = { reads: "Looks", changes: "Changes things in Shrike", sends: "Sends to the target", yolo: "Only in YOLO mode" };
  function drawShape() {
    for (const b of $("mc-shapes").children) b.setAttribute("aria-pressed", String(b.dataset.shape === shape));
    $("mc-steps").replaceChildren(...HOW[shape].map((t) => el("li", null, t)));
    $("mc-text").textContent = data.settings[shape];
  }
  const MAY = { all: "Everything on the tool list", ask: "Asks before each send", no: "Nothing, disconnected", "": "Waits for your answer" };
  const decide = async (name, may, said) => { try { data = await api("/api/agents/decide", true, { name, may }); draw(); toast(said); } catch (e) { toast(e.message); } };
  function drawAgents() {
    const list = data.agents, here = list.filter((a) => a.here).length;
    $("mc-here").textContent = here ? here + " connected" : "";
    $("mc-none").hidden = !!list.length;
    $("mc-none").textContent = "No agent has connected yet. Follow the steps below.";
    $("mc-agents").closest("table").hidden = !list.length;
    $("mc-agents").replaceChildren(...list.map((a) => {
      const tr = el("tr", a.may ? "" : "ag-new"), now = el("td"), acts = el("td"), box = el("div", "actions");
      now.append(el("span", "led " + (a.may === "no" ? "off" : a.here ? "on" : "off")), el("span", null, a.here ? a.copies > 1 ? a.copies + " connections" : "Connected" : "Away"));
      const add = (label, cls, may, said) => { const b = el("button", "btn " + cls, label); b.setAttribute("aria-label", label + ": " + a.name); b.addEventListener("click", () => decide(a.name, may, said)); box.append(b); };
      if (a.may !== "all") add("Allow", a.may ? "quiet" : "primary core", "all", a.name + " may use Shrike.");
      if (a.may !== "ask" && !data.yolo.on) add("Ask before each send", "quiet", "ask", a.name + " asks before each send.");
      if (a.may !== "no") add(a.may ? "Disconnect" : "Refuse", "quiet", "no", a.name + " can no longer use Shrike.");
      if (!a.here && a.may) add("Forget", "quiet", "forget", a.name + " will be asked about again.");
      acts.append(box);
      tr.append(el("td", "m", a.name + (a.version ? " " + a.version : "")), now, el("td", "small", a.at ? a.tool + ", " + when(a.at) : "Not yet"), el("td", null, String(a.calls)),
        el("td", a.may ? "small" : "lv lv-medium", data.yolo.on && a.may === "all" ? "Everything (YOLO mode)" : MAY[a.may]), acts);
      return tr;
    }));
  }
  function drawYolo() {
    const on = data.yolo.on;
    $("mc-yolo").classList.toggle("on", on);
    $("mc-yolo-off").hidden = on; $("mc-yolo-on").hidden = !on;
    $("mc-yolo-since").textContent = on ? "Since " + when(data.yolo.since) + (data.yolo.start ? ", because Shrike was started with --yolo." : ".") : "";
  }
  async function yolo(on) {
    try { data = await api("/api/agents/yolo", true, { on, word: $("mc-word").value }); $("mc-word").value = ""; $("mc-yolo-go").disabled = true; draw(); toast(on ? "YOLO mode is on." : "YOLO mode is off."); document.dispatchEvent(new CustomEvent("shrike:tick")); }
    catch (e) { toast(e.message); }
  }
  function draw() {
    drawShape();
    drawAgents();
    drawYolo();
    $("mc-tools").replaceChildren(...["reads", "changes", "sends", "yolo"].flatMap((k) => data.tools.filter((t) => t.kind === k).map((t) => {
      const tr = el("tr"); tr.append(el("td", "m", t.name), el("td", k === "sends" || k === "yolo" ? "lv lv-medium" : "small", KIND[k]), el("td", null, t.what)); return tr;
    })));
    $("mc-count").textContent = String(data.tools.length);
  }
  const load = async () => {
    try { data = await api("/api/mcp"); draw(); }
    catch (e) { if (!data) { $("mc-none").hidden = false; $("mc-none").textContent = "The list could not be loaded: " + e.message; } }
  };
  for (const b of $("mc-shapes").children) b.addEventListener("click", () => { shape = b.dataset.shape; if (data) drawShape(); });
  $("mc-copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("mc-text").textContent); toast("Copied."); }
    catch (e) { getSelection().selectAllChildren($("mc-text")); toast("Press Ctrl+C to copy."); }
  });
  $("mc-test").addEventListener("click", async () => {
    const st = $("mc-state"), b = $("mc-test");
    b.disabled = true; st.className = "note inline"; st.textContent = "Testing.";
    try { const r = await api("/api/mcp/test", true, {}); st.textContent = "It works. " + r.tools + " tools, and " + (r.sessions.length === 1 ? "one session" : r.sessions.length + " sessions") + " running."; }
    catch (e) { st.className = "note inline bad"; st.textContent = e.message; }
    b.disabled = false;
  });
  $("mc-word").addEventListener("input", () => { $("mc-yolo-go").disabled = $("mc-word").value.trim().toUpperCase() !== "YOLO"; });
  $("mc-yolo-go").addEventListener("click", () => yolo(true));
  $("mc-yolo-stop").addEventListener("click", () => yolo(false));
  setInterval(async () => {                                 // the list lives, but never moves a button you are about to press
    if (currentView !== "mcp" || document.hidden) return;
    if (!data) return load();
    try { const d = await api("/api/mcp"), same = JSON.stringify([d.agents, d.yolo]) === JSON.stringify([data.agents, data.yolo]); data = d; if (!same) { drawAgents(); drawYolo(); } } catch (e) { /* the top bar says so */ }
  }, 3000);
  $("mc-rights").addEventListener("click", () => show("scope"));
  document.addEventListener("shrike:view", (e) => { if (e.detail === "mcp") load(); });
  if (typeof currentView !== "undefined" && currentView === "mcp") load();
})();
