// Evidence as images: draws text onto a canvas in this window and saves PNG pages in the reports folder.
// Nothing is installed and nothing leaves the PC. Secrets are masked by the server before the text gets here.
"use strict";
window.shrikeImages = (() => {
  const WRAP = 150, LINES = 90, LH = 19, PAD = 22, FONT = "13px Consolas, 'Cascadia Mono', 'DejaVu Sans Mono', monospace";
  function wrap(text) {
    const out = [];
    for (const line of String(text).replace(/\t/g, "    ").split("\n")) {
      if (line.length <= WRAP) { out.push(line); continue; }
      for (let i = 0; i < line.length; i += WRAP) out.push((i ? "  ↪ " : "") + line.slice(i, i + WRAP));
    }
    return out;
  }
  function render(title, text) {
    const lines = wrap(text), pages = [], total = Math.max(1, Math.ceil(lines.length / LINES)), stamp = new Date().toLocaleString("en-GB");
    const probe = document.createElement("canvas").getContext("2d");
    probe.font = FONT;
    const cw = probe.measureText("M").width;
    for (let p = 0; p < total; p++) {
      const chunk = lines.slice(p * LINES, (p + 1) * LINES);
      const width = Math.ceil(Math.max(60, Math.min(WRAP + 4, Math.max(title.length, ...chunk.map((l) => l.length)))) * cw + PAD * 2);
      const height = (chunk.length + 4) * LH + PAD * 2;
      const c = document.createElement("canvas");
      c.width = width; c.height = height;
      const g = c.getContext("2d");
      g.fillStyle = "#16181d"; g.fillRect(0, 0, width, height);
      g.font = "bold " + FONT; g.fillStyle = "#ffffff"; g.textBaseline = "top";
      g.fillText(title, PAD, PAD);
      g.font = FONT;
      chunk.forEach((l, i) => {
        const y = PAD + (i + 2) * LH;
        if (/^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD) |^HTTP\/[\d.]+ \d{3}|^#+ |^=+|^-{3,}/.test(l)) { g.fillStyle = "#8fc1ff"; }
        else if (/\[masked|\[hidden|\[maskerat|\[dold/.test(l)) { g.fillStyle = "#e0b060"; }
        else if (/^[A-Za-z0-9-]+: /.test(l)) { g.fillStyle = "#b9c3d0"; }
        else g.fillStyle = "#e6e6e6";
        g.fillText(l, PAD, y);
      });
      g.fillStyle = "#7d8590";
      g.fillText("Shrike · " + stamp + " · page " + (p + 1) + " of " + total, PAD, height - PAD - LH + 4);
      pages.push(c.toDataURL("image/png"));
    }
    return pages;
  }
  async function save(name, title, text) {
    const r = await api("/api/evidence/png", true, { name, pages: render(title, text) });
    toast(r.paths.length === 1 ? "The image is saved: " + r.paths[0] : r.paths.length + " images saved in " + r.paths[0].replace(/[\\/][^\\/]+$/, ""));
    return r.paths;
  }

  document.addEventListener("DOMContentLoaded", () => {
    const pBtn = document.getElementById("p-to-img");
    if (pBtn) pBtn.addEventListener("click", async () => {
      const m = location.hash.match(/^#proxy\/(\d+)/);
      if (!m) return toast("Open a request in the history first.");
      try { const d = await api("/api/evidence/flow?id=" + m[1]); await save(d.name, "Request #" + m[1], d.text); } catch (e) { toast(e.message); }
    });
    const wBtn = document.getElementById("w-ev-img");
    if (wBtn) wBtn.addEventListener("click", async () => {
      const st = $("w-ev-state"), title = $("w-ev-title").value.trim() || "Evidence";
      wBtn.disabled = true;
      try {
        const prog = $("w-program").value;
        const r = await api("/api/workspace/evidence", true, { program: prog, title, flows: $("w-ev-flows").value, redact: $("w-ev-redact").checked, keep: $("w-ev-keep").value });
        const paths = await save("evidence-" + title.toLowerCase().replace(/[^a-z0-9åäö]+/g, "-").slice(0, 40), title, r.text);
        st.className = "note inline"; st.textContent = paths.length + " image" + (paths.length > 1 ? "s" : "") + " and the text file saved.";
      } catch (e) { st.className = "note inline bad"; st.textContent = e.message; }
      wBtn.disabled = false;
    });
  });
  return { render, save };
})();
