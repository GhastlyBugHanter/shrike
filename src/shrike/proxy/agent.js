/* DOM monitor agent. Injected by the local proxy into in-scope HTML pages in the test browser only.
   It only WATCHES: it logs postMessage listeners, incoming messages and dangerous sinks that receive the
   canary string, and reports them to a random address on the same host, where the proxy answers locally.
   Nothing it records is ever sent to the target. It never sends messages or changes the page. */
(function () {
  "use strict";
  if (window["__BK_MARK__"]) return;
  try { Object.defineProperty(window, "__BK_MARK__", { value: 1 }); } catch (e) { return; }

  var CANARY = "__BK_CANARY__";
  var EP = "/__BK_MARK__/dom";
  var MAX_EVENTS = 600;           // per document, so a chatty page cannot flood the log
  var sent = 0, queue = [], timer = null;
  var beacon = navigator.sendBeacon ? navigator.sendBeacon.bind(navigator) : null;
  var origFetch = window.fetch;
  var setT = window.setTimeout;
  var isTop = false;
  try { isTop = window === window.top; } catch (e) {}

  function flush() {
    timer = null;
    if (!queue.length) return;
    var body = JSON.stringify({ page: location.href, origin: location.origin, top: isTop, events: queue.splice(0, 100) });
    var ok = false;
    try { ok = beacon && beacon(EP, new Blob([body], { type: "text/plain" })); } catch (e) {}
    if (!ok && origFetch) {
      try { origFetch.call(window, EP, { method: "POST", body: body, keepalive: true, credentials: "omit" }).catch(function () {}); } catch (e) {}
    }
    if (queue.length) timer = setT.call(window, flush, 300);
  }
  function rec(ev) {
    if (sent >= MAX_EVENTS) return;
    sent++;
    ev.ts = Date.now();
    queue.push(ev);
    if (!timer) timer = setT.call(window, flush, 400);
  }
  function str(v, n) {
    n = n || 3000;
    var s;
    if (typeof v === "string") s = v;
    else { try { s = JSON.stringify(v); } catch (e) { s = undefined; } if (s === undefined) { try { s = String(v); } catch (e) { s = "[?]"; } } }
    return s.length > n ? s.slice(0, n) + " …[" + s.length + " characters]" : s;
  }
  function where() {
    var s = "";
    try { s = new Error().stack || ""; } catch (e) {}
    return s.split("\n").slice(3, 7).map(function (x) { return x.trim(); }).filter(function (x) { return x.indexOf("__BK_MARK__") < 0; }).join(" | ").slice(0, 600);
  }
  function hasCanary(v) {
    if (!CANARY) return false;
    try { return (typeof v === "string" ? v : str(v, 200000)).indexOf(CANARY) >= 0; } catch (e) { return false; }
  }

  // ---- postMessage listeners: recorded, never wrapped, so the page behaves exactly as before
  function describe(fn, how) {
    var src = "";
    try { src = Function.prototype.toString.call(fn); } catch (e) { src = "[cannot be read]"; }
    rec({ k: "listener", how: how, src: src.slice(0, 6000), len: src.length, native: /\{\s*\[native code\]\s*\}$/.test(src),
          origin_check: /\.origin\b|\borigin\s*(===?|!==?)/.test(src), source_check: /\.source\b/.test(src), at: where() });
  }
  var AEL = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, fn, opts) {
    try {
      if (type === "message" && fn && (this === window || (typeof MessagePort !== "undefined" && this instanceof MessagePort) ||
          (typeof BroadcastChannel !== "undefined" && this instanceof BroadcastChannel))) {
        describe(typeof fn === "function" ? fn : fn.handleEvent, this === window ? "addEventListener" : (this.constructor && this.constructor.name) || "port");
      }
    } catch (e) {}
    return AEL.apply(this, arguments);
  };
  try {
    var d = Object.getOwnPropertyDescriptor(window, "onmessage") || Object.getOwnPropertyDescriptor(Window.prototype, "onmessage");
    if (d && d.set && d.configurable) {
      Object.defineProperty(window, "onmessage", { configurable: true, enumerable: d.enumerable, get: function () { return d.get.call(this); },
        set: function (fn) { try { if (typeof fn === "function") describe(fn, "onmessage"); } catch (e) {} return d.set.call(this, fn); } });
    }
  } catch (e) {}

  // ---- every message that arrives at this window (registered first, so it sees all of them)
  AEL.call(window, "message", function (e) {
    try {
      var src = "unknown";
      try {
        if (e.source === window) src = "same window";
        else if (e.source === window.parent && !isTop) src = "parent";
        else if (e.source === window.opener) src = "opener";
        else if (e.source) { for (var i = 0; i < window.frames.length; i++) if (window.frames[i] === e.source) { src = "own iframe " + i; break; } }
      } catch (x) {}
      rec({ k: "msg_in", from: e.origin || "(empty)", via: src, data: str(e.data), type: typeof e.data, canary: hasCanary(e.data) });
    } catch (x) {}
  }, true);

  // ---- sinks: logged when the value holds the canary, or (for URL sinks) when it is a javascript:/data: URL
  function hit(sink, v) {
    try {
      if (v == null || typeof v === "function") return;
      var s = typeof v === "string" ? v : str(v, 20000);
      var js = /^\s*(javascript|data|vbscript):/i.test(s);
      if (hasCanary(s) || (js && /src|href|open|navigat|location|action/i.test(sink))) {
        rec({ k: "sink", sink: sink, value: str(s, 2000), canary: hasCanary(s), js_url: js, at: where() });
      }
    } catch (e) {}
  }
  function hookSetter(proto, prop, name) {
    try {
      var d = Object.getOwnPropertyDescriptor(proto, prop);
      if (!d || !d.set || !d.configurable) return;
      Object.defineProperty(proto, prop, { configurable: true, enumerable: d.enumerable, get: d.get,
        set: function (v) { hit(name, v); return d.set.call(this, v); } });
    } catch (e) {}
  }
  function hookMethod(obj, prop, name, argIndex) {
    try {
      var orig = obj[prop];
      if (typeof orig !== "function") return;
      var wrapped = function () { if (arguments.length > argIndex) hit(name, arguments[argIndex]); return orig.apply(this, arguments); };
      try { Object.defineProperty(wrapped, "name", { value: orig.name }); } catch (e) {}
      try { wrapped.toString = function () { return Function.prototype.toString.call(orig); }; } catch (e) {}
      obj[prop] = wrapped;
    } catch (e) {}
  }
  hookSetter(Element.prototype, "innerHTML", "innerHTML");
  hookSetter(Element.prototype, "outerHTML", "outerHTML");
  hookMethod(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", 1);
  hookMethod(Document.prototype, "write", "document.write", 0);
  hookMethod(Document.prototype, "writeln", "document.writeln", 0);
  hookMethod(Range.prototype, "createContextualFragment", "createContextualFragment", 0);
  hookMethod(window, "eval", "eval", 0);
  hookMethod(window, "setTimeout", "setTimeout(string)", 0);
  hookMethod(window, "setInterval", "setInterval(string)", 0);
  hookMethod(window, "open", "window.open", 0);
  if (window.HTMLIFrameElement) { hookSetter(HTMLIFrameElement.prototype, "src", "iframe.src"); hookSetter(HTMLIFrameElement.prototype, "srcdoc", "iframe.srcdoc"); }
  if (window.HTMLScriptElement) { hookSetter(HTMLScriptElement.prototype, "src", "script.src"); hookSetter(HTMLScriptElement.prototype, "text", "script.text"); }
  if (window.HTMLAnchorElement) hookSetter(HTMLAnchorElement.prototype, "href", "a.href");
  if (window.HTMLFormElement) hookSetter(HTMLFormElement.prototype, "action", "form.action");
  try {
    var SA = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (n, v) {
      try { var ln = String(n).toLowerCase(); if (/^(src|srcdoc|href|action|formaction)$|^on/.test(ln)) hit("setAttribute(" + ln + ")", v); } catch (e) {}
      return SA.apply(this, arguments);
    };
  } catch (e) {}
  // Navigations (also location.href = ..., which cannot be hooked directly) through the Navigation API.
  try {
    if (window.navigation && navigation.addEventListener) {
      navigation.addEventListener("navigate", function (e) { try { hit("navigation", e.destination && e.destination.url); } catch (x) {} });
    }
  } catch (e) {}

  // ---- the canary already sitting in a source when the page loads
  try {
    var srcs = { "location.search": location.search, "location.hash": location.hash, "document.referrer": document.referrer, "window.name": window.name };
    for (var k in srcs) if (hasCanary(srcs[k])) rec({ k: "source", source: k, value: str(srcs[k], 1000) });
  } catch (e) {}

  rec({ k: "loaded", referrer: str(document.referrer || "", 500) });
  AEL.call(window, "pagehide", flush);
})();
