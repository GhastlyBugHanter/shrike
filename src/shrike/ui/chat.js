// Assistant: chats with Claude Code on this PC. Everything shown comes from the model or the target, so it is
// only written as text (code blocks are split out, never parsed as HTML).
"use strict";
(() => {
  let conv = 0, last = 0, data = null, timer = null, busy = false, first = true;
  const TOOLNAME = (n) => String(n || "").replace(/^mcp__shrike__/, "Shrike: ");

  // Light formatting for the assistant's answers: code blocks, **bold**, `code`, lists and headings. Built from text nodes only, never HTML.
  function inline(node, text) {
    String(text).split(/(\*\*[^*\n]+\*\*|`[^`\n]+`)/).forEach((p) => {
      if (!p) return;
      if (p.length > 4 && p.startsWith("**") && p.endsWith("**")) node.append(el("strong", null, p.slice(2, -2)));
      else if (p.length > 2 && p.startsWith("`") && p.endsWith("`")) node.append(el("code", null, p.slice(1, -1)));
      else node.append(document.createTextNode(p));
    });
  }
  function prose(node, text) {
    let list = null, para = null;
    for (const line of String(text).split("\n")) {
      const bullet = line.match(/^\s*(?:[-*]|\d+[.)])\s+(.*)$/), head = line.match(/^#{1,4}\s+(.*)$/);
      if (bullet) {
        if (!list) { list = el("ul", "md-list"); node.append(list); }
        const li = el("li"); inline(li, bullet[1]); list.append(li); para = null;
        continue;
      }
      list = null;
      if (head) { const h = el("div", "md-head"); inline(h, head[1]); node.append(h); para = null; continue; }
      if (!line.trim()) { para = null; continue; }
      if (!para) { para = el("p", "md-p"); node.append(para); } else para.append(document.createTextNode("\n"));
      inline(para, line);
    }
  }
  function richText(node, text) {
    const parts = String(text).split(/```[a-zA-Z0-9_-]*\n?/);
    parts.forEach((p, i) => { if (!p) return; if (i % 2) node.append(el("pre", null, p.replace(/\n$/, ""))); else prose(node, p); });
  }
  function msgEl(m) {
    if (m.role === "user") return el("div", "msg me", m.text);
    if (m.role === "assistant" && m.kind === "text") { const d = el("div", "msg ai"); richText(d, m.text); return d; }
    if (m.kind === "tool") {
      const d = el("details", "msg-tool"), s = el("summary", null, "→ " + TOOLNAME(m.text));
      d.append(s, el("pre", null, JSON.stringify(m.meta.input, null, 2)));
      return d;
    }
    if (m.kind === "result") {
      const d = el("details", "msg-tool"), s = el("summary", null, (m.meta.error ? "✕ error from the tool" : "← result") + " (" + m.text.length + " characters)");
      d.append(s, el("pre", null, m.text));
      return d;
    }
    if (m.kind === "error") return el("div", "msg err", m.text);
    if (m.kind === "done") return el("div", "msg-meta", "Done" + (m.meta.ms ? " in " + Math.round(m.meta.ms / 1000) + " s" : "") + (m.meta.model ? " · " + m.meta.model : ""));
    return el("div", "msg-meta", m.text);
  }

  function drawConvs() {
    const ul = $("ch-convs");
    ul.replaceChildren();
    for (const c of data.convs) {
      const li = el("li", c.id === conv ? "sel" : null);
      li.append(el("span", null, c.title), el("span", "sub", c.model || ""));
      li.addEventListener("click", () => openConv(c.id));
      const del = el("button", "x", "Delete");
      del.setAttribute("aria-label", "Delete the chat " + c.title);
      del.addEventListener("click", async (e) => {
        e.stopPropagation();
        if (!confirmDelete(c)) return;
        try { await api("/api/chat/delete", true, { conv: c.id }); if (c.id === conv) openConv(0); else run(); } catch (x) { toast(x.message); }
      });
      li.append(del);
      ul.append(li);
    }
    if (!data.convs.length) ul.append(el("li", "seen", "No chats yet."));
  }
  function confirmDelete(c) { return window.confirm ? window.confirm("Delete the chat \"" + c.title + "\"?") : false; }

  function drawAsks() {
    const box = $("ch-asks");
    box.replaceChildren();
    for (const p of data.pending) {
      const d = el("div", "ask");
      d.append(el("strong", null, "The assistant wants to run " + TOOLNAME(p.tool)));
      const inp = p.input || {};
      d.append(el("pre", null, inp.raw ? (inp.target || "") + "\n" + inp.raw : JSON.stringify(inp, null, 2)));
      const yes = el("button", "btn primary core", "Allow"), no = el("button", "btn quiet", "Refuse");
      yes.addEventListener("click", () => answer(p.id, true));
      no.addEventListener("click", () => answer(p.id, false));
      const row = el("div", "actions"); row.append(yes, no);
      d.append(row);
      box.append(d);
    }
  }
  async function answer(id, allow) { try { await api("/api/chat/decide", true, { id, allow }); run(); } catch (e) { toast(e.message); } }

  function drawControls() {
    const st = data.settings, sel = $("ch-model");
    if (document.activeElement !== sel) {
      const models = st.models.includes(st.model) ? st.models : st.models.concat([st.model]);
      sel.replaceChildren(...models.map((m) => new Option(m, m)), new Option("Another model…", "__other"));
      sel.value = st.model;
    }
    $("ch-mode").value = st.mode;
    const mine = data.running && data.running_conv === conv;
    $("ch-send").disabled = data.running;
    $("ch-stop").hidden = !data.running;
    $("ch-state").textContent = data.running ? (mine ? "The assistant is working." : "Another chat is working.") : "";
    $("ch-pulse").textContent = !data.claude
      ? "Claude Code was not found. Install it, or write its path as claude_path under [chat] in config.ini."
      : (st.mode === "auto" ? "Works on its own: Shrike's tools and file changes run without asking. Scope and speed limit still apply." : "Asks first: you allow everything that sends traffic or changes something.");
  }

  async function load() {
    const d = await api("/api/chat?" + new URLSearchParams({ conv: String(conv), since: String(last) }));
    if (first && !conv) {
      first = false;
      const pickConv = d.running_conv || (d.convs[0] && d.convs[0].id);
      if (pickConv) return openConv(pickConv);
    }
    first = false;
    data = d;
    const box = $("ch-msgs"), atEnd = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
    for (const m of d.messages) { box.append(msgEl(m)); last = Math.max(last, m.id); }
    if (d.messages.length && atEnd) box.scrollTop = box.scrollHeight;
    if (!conv && !box.children.length) box.append(el("p", "empty", "Write below to start a new chat. The assistant can read the history, the DOM monitor and the workspace, and send requests through Shrike."));
    drawConvs(); drawAsks(); drawControls();
    clearTimeout(timer);
    if (currentView === "chat") timer = setTimeout(run, d.running || d.pending.length ? 900 : 3000);
  }
  const run = () => load().catch((e) => { toast(e.message); clearTimeout(timer); if (currentView === "chat") timer = setTimeout(run, 4000); });

  function openConv(id) { conv = id; last = 0; $("ch-msgs").replaceChildren(); run(); }

  async function send() {
    const text = $("ch-text").value.trim();
    if (!text || busy) return;
    busy = true;
    try {
      const r = await api("/api/chat/send", true, { conv, text, model: $("ch-model").value, mode: $("ch-mode").value });
      $("ch-text").value = "";
      if (r.conv !== conv) { conv = r.conv; last = 0; $("ch-msgs").replaceChildren(); }
      run();
    } catch (e) { toast(e.message); }
    busy = false;
  }
  $("ch-send").addEventListener("click", send);
  $("ch-text").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } });
  $("ch-stop").addEventListener("click", async () => { try { await api("/api/chat/stop", true); run(); } catch (e) { toast(e.message); } });
  $("ch-new").addEventListener("click", () => { first = false; openConv(0); });
  $("ch-mode").addEventListener("change", async () => { try { data.settings = await api("/api/chat/settings", true, { mode: $("ch-mode").value }); drawControls(); } catch (e) { toast(e.message); } });
  $("ch-model").addEventListener("change", async () => {
    let m = $("ch-model").value;
    if (m === "__other") {
      m = (window.prompt ? window.prompt("Model name, e.g. claude-opus-5-6 or sonnet:") : "") || "";
      if (!m.trim()) { $("ch-model").value = data.settings.model; return; }
      try { await api("/api/chat/settings", true, { models: data.settings.models.concat([m.trim()]) }); } catch (e) { toast(e.message); return; }
    }
    try { data.settings = await api("/api/chat/settings", true, { model: m.trim() }); drawControls(); } catch (e) { toast(e.message); }
  });

  document.addEventListener("shrike:view", (e) => { clearTimeout(timer); if (e.detail === "chat") run(); });
  if (typeof currentView !== "undefined" && currentView === "chat") run();
})();
