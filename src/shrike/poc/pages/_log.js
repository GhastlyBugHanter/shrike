// Shared by every PoC page: logs to the PoC server on this page's own origin.
window.bk = (function () {
  var out = null;
  function line(kind, data) {
    if (!out) out = document.getElementById("log");
    var s = new Date().toLocaleTimeString() + "  " + kind + "  " + (typeof data === "string" ? data : JSON.stringify(data));
    if (out) out.textContent = s + "\n" + out.textContent;
    try {
      navigator.sendBeacon("/log", new Blob([JSON.stringify({ page: location.pathname + location.search, kind: kind, data: data })], { type: "text/plain" }));
    } catch (e) {}
  }
  function q(name, dflt) { var v = new URLSearchParams(location.search).get(name); return v === null ? (dflt || "") : v; }
  function parse(t) { try { return JSON.parse(t); } catch (e) { return t; } }
  window.addEventListener("message", function (e) {
    var data; try { data = JSON.parse(JSON.stringify(e.data)); } catch (x) { data = String(e.data); }
    line("message in from " + e.origin, data);
  });
  return { log: line, q: q, parse: parse };
})();
