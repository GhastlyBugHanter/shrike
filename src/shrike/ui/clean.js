// Clean up: mask, delete, archive and shrink. Long runs go on in the background and are followed here.
"use strict";
(() => {
  let following = 0;
  const args = () => ({ host: $("cl-host").value, older_hours: Number($("cl-age").value) || 0 });
  const buttons = ["cl-logins", "cl-secrets", "cl-delete", "cl-shrink", "cl-archive", "cl-count"];
  const lock = (on) => { for (const id of buttons) $(id).disabled = on; };
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  async function hosts() {
    const d = await api("/api/map/hosts"), sel = $("cl-host"), keep = sel.value;
    sel.replaceChildren(new Option("All hosts", ""), new Option("Hosts of the chosen program", "@scope"), ...d.hosts.map((h) => new Option(h.host + " (" + h.requests + ")", h.host)));
    if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;
    $("lk-host").replaceChildren(new Option("The chosen program", "@scope"), ...d.hosts.map((h) => new Option(h.host + " and everything under it", h.host)));
    drawLocks((await api("/api/locks")).rows);
  }
  const day = (t) => new Date(t * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
  function drawLocks(rows) {
    $("lk-list").replaceChildren(...rows.map((r) => {
      const li = el("li"), b = el("button", "btn quiet", "Unlock"), text = el("span", "lk-text");
      text.append(el("strong", null, r.name), el("span", "sub", reqs(r.requests) + ", since " + day(r.created) + ". " + r.hosts.join(", ")));
      b.addEventListener("click", async () => {
        if (window.prompt("Is the report closed? Write UNLOCK to let its traffic be cleaned again.") !== "UNLOCK") return;
        try { drawLocks((await api("/api/locks/remove", true, { name: r.name, confirm: "UNLOCK" })).rows); toast("Unlocked."); } catch (e) { toast(e.message); }
      });
      li.append(text, b);
      return li;
    }));
    if (!rows.length) $("lk-list").append(el("li", "empty", "Nothing is locked."));
  }
  async function follow(id) {
    const mine = ++following, line = $("cl-job");
    line.hidden = false;
    for (;;) {
      const j = (await api("/api/job?id=" + id)).job;
      if (!j) throw new Error("The job no longer exists.");
      if (mine === following) line.textContent = j.running ? (j.step || "Working") + (j.total ? ", " + j.done + " of " + j.total : "") + ". You can work on another page meanwhile." : "";
      if (!j.running) { line.hidden = true; if (j.error) throw new Error(j.error); return j.result; }
      await wait(800);
    }
  }
  async function send(payload) {
    const r = await api("/api/history/scrub", true, Object.assign(payload, args()));
    return r.job ? follow(r.job.id) : r;
  }
  async function count() {
    try {
      const r = await send({ action: "preview" });
      $("cl-result").textContent = reqs(r.flows) + " chosen. " + r.logins + " of them are logins with a password, " + r.with_secrets +
        " hold sessions, keys or sensitive fields." + (r.repeater_with_secrets ? " " + r.repeater_with_secrets + " saved Repeater requests hold secrets." : "") + (r.locked ? " " + reqs(r.locked) + " belong to a locked report." : "") + (r.saved ? " " + reqs(r.saved) + " you saved or noted cannot be deleted here." : "");
    } catch (e) { $("cl-result").textContent = e.message; }
  }
  const reqs = (n) => n + (n === 1 ? " request" : " requests");
  const mb = (n) => (n >= 1073741824 ? (n / 1073741824).toFixed(1) + " GB" : Math.round(n / 1048576) + " MB");
  async function run(payload, say) {
    lock(true);
    try {
      const r = await send(payload);
      toast(say(r) + (r.packed === false ? " But the file was not compacted, so it is as large as before and may still hold old values. " + (r.why || "") : ""));
      await hosts(); await count();
    } catch (e) { toast(e.message); }
    lock(false);
  }
  const masked = (r) => reqs(r.masked) + " masked" + (r.repeater ? ", and " + r.repeater + " in Repeater" : "") + "." + spared(r);
  const spared = (r) => (r.locked ? " " + reqs(r.locked) + " behind a locked report left alone." : "") + (r.saved ? " " + reqs(r.saved) + " that you saved or noted left alone." : "");
  $("lk-add").addEventListener("click", async () => {
    try { drawLocks((await api("/api/locks/add", true, { name: $("lk-name").value, host: $("lk-host").value })).rows); $("lk-name").value = ""; toast("Locked."); } catch (e) { toast(e.message); }
  });
  $("cl-count").addEventListener("click", count);
  $("cl-logins").addEventListener("click", () => run({ action: "mask", mode: "logins" }, masked));
  $("cl-secrets").addEventListener("click", () => { if (window.confirm("Mask all secrets in the chosen requests? This cannot be undone.")) run({ action: "mask", mode: "secrets" }, masked); });
  $("cl-delete").addEventListener("click", () => {
    if (window.prompt("Write DELETE to remove the chosen requests for good.") === "DELETE") run({ action: "delete", confirm: "DELETE" }, (r) => reqs(r.deleted) + " deleted." + spared(r));
  });
  $("cl-shrink").addEventListener("click", () => run({ action: "shrink", backup: $("cl-backup").checked },
    (r) => (r.moved ? r.moved + " responses merged." : "All responses were already merged.") + (r.packed === false ? "" : " The database went from " + mb(r.before) + " to " + mb(r.after) + ".") + (r.backup ? " The backup is in " + r.backup + "." : "")));
  $("cl-archive").addEventListener("click", () => {
    const name = $("cl-aname").value.trim();
    if (!name) return toast("Give the archive a name.");
    if (window.confirm("Move the chosen requests to the session " + name + "?")) run({ action: "archive", session: name }, (r) => reqs(r.moved) + " moved to the session " + name + "." + (r.kept ? " " + r.kept + " of them also kept here." : ""));
  });
  const enter = () => {
    hosts().then(async () => {
      const j = (await api("/api/job?kind=history")).job;
      if (j && j.running) { lock(true); follow(j.id).catch(() => {}).then(() => { lock(false); count(); }); } else { $("cl-result").textContent = "Click Count to see what you have chosen."; }
    }).catch((x) => toast(x.message));
  };
  document.addEventListener("shrike:view", (e) => { if (e.detail === "clean") enter(); });
  if (typeof currentView !== "undefined" && currentView === "clean") enter();
})();
