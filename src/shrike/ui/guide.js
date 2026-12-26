// The Guide panel: instructions for the page you are on. The texts are in guide.json, which also makes docs/GUIDE.md.
"use strict";
(() => {
  let texts = null;
  const box = $("guide"), btn = $("guide-open");

  const TAB = { icpt: "intercept", rules: "rules" };     // Proxy holds three tools behind tabs
  const page = () => (currentView === "proxy" && TAB[$("view-proxy").dataset.tab]) || currentView;

  function draw() {
    const g = texts[page()], body = $("g-body");
    body.replaceChildren();
    $("g-title").textContent = g ? g.title : "Guide";
    if (!g) return body.append(el("p", "note", "The instructions for this page are not written yet."));
    body.append(el("p", "lead", g.what));
    for (const part of g.how) {
      body.append(el("h3", null, part.title));
      const ol = el("ol");
      for (const step of part.steps) ol.append(el("li", null, step));
      body.append(ol);
    }
    if (g.words) {
      body.append(el("h3", null, "What the results mean"));
      const dl = el("dl");
      for (const [word, means] of g.words) dl.append(el("dt", null, word), el("dd", null, means));
      body.append(dl);
    }
    body.append(el("h3", null, "Good to know"));
    const ul = el("ul");
    for (const t of g.know) ul.append(el("li", null, t));
    body.append(ul);
    body.scrollTop = 0;
  }

  async function toggle(on) {
    if (on && !texts) { try { texts = await (await fetch("guide.json")).json(); } catch (e) { return toast("The guide could not be read."); } }
    if (on) draw();
    box.hidden = !on;
    document.body.classList.toggle("with-guide", on);
    btn.setAttribute("aria-expanded", String(on));
  }
  btn.addEventListener("click", () => toggle(box.hidden));
  $("g-close").addEventListener("click", () => { toggle(false); btn.focus(); });
  document.addEventListener("keydown", (e) => {
    if (e.key === "F1") { e.preventDefault(); toggle(box.hidden); }
    else if (e.key === "Escape" && box.contains(document.activeElement)) toggle(false);
  });
  document.addEventListener("shrike:view", () => { if (!box.hidden) draw(); });
  new MutationObserver(() => { if (!box.hidden) draw(); }).observe($("view-proxy"), { attributeFilter: ["data-tab"] });
})();
