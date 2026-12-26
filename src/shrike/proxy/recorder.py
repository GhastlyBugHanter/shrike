"""The mitmproxy add-on: writes each exchange to the history, stamps the User-Agent marker
and holds browser traffic to in-scope hosts under a fixed pace."""
import json
import time

from . import domwatch
from .. import net
from . import intercept as icpt
from ..scope.gate import marker_header



def _headers(msg):
    return [(k.decode("latin-1"), v.decode("latin-1")) for k, v in msg.headers.fields]


def _origin(req):
    default = (req.scheme == "https" and req.port == 443) or (req.scheme == "http" and req.port == 80)
    return "%s://%s%s" % (req.scheme, req.pretty_host, "" if default else ":%d" % req.port)


def _streamed(msg):
    return bool(getattr(msg, "stream", False))


def _declared_len(msg):
    try:
        return int(msg.headers.get("Content-Length", "") or 0)
    except ValueError:
        return 0


def _content(msg):
    if _streamed(msg):
        return b""   # passed straight through, never held in memory
    try:
        return net.content(msg)                     # unpacked when possible, and never without a limit
    except Exception:
        return getattr(msg, "raw_content", None) or b""


class Recorder:
    def __init__(self, history, marker="", gate=None, dom_settings=None, intercept=None, rules=None, profile_of=None):
        self.history, self.marker, self.gate, self.intercept, self.rules = history, marker.strip(), gate, intercept, rules
        self.dom_settings, self.profile_of = dom_settings, profile_of
        self.dom = None if dom_settings is None else history if hasattr(history, "dom_add") else domwatch.DomLog(history.db)

    def _paced(self, host):
        g = self.gate
        return g is not None and g.defined() and g.in_scope(host)

    # mitmproxy hooks -------------------------------------------------
    def http_connect(self, flow):
        """Runs before the proxy connects anywhere, so a refused host never even sees a handshake."""
        why = self.gate.connect_block(flow.request.host) if self.gate is not None else ""
        if why:
            self._outside_block(flow, why)

    async def request(self, flow):
        try:
            await self._request(flow)
        except Exception as e:           # a fault here must stop the request, not let it out unchecked
            import logging
            logging.getLogger("shrike").exception("request hook")
            self._refuse(flow, "Internal error in the proxy (%s), so the request was stopped." % type(e).__name__)

    async def _request(self, flow):
        if self.dom_settings.local(flow.request.path) if self.dom_settings is not None else flow.request.path.startswith(domwatch.PREFIX):
            self._dom_local(flow)   # the DOM-spion agent's own paths: answered here, never sent anywhere
            return
        if self.gate is not None and self.gate.paused:
            self._block(flow)
            return
        why = self.gate.browser_block(flow.request.pretty_host, flow.request.path) if self.gate is not None else ""
        if why:
            self._outside_block(flow, why)
            return
        self._mark(flow)
        if self._rules_apply(flow, "req"):
            flow.metadata["bk_tool"] = "proxy-rule"
            self._mark(flow)              # a rule can never take the marker away
        if self.intercept is not None and not _streamed(flow.request) and self.intercept.wants(flow, self.gate, "request"):
            action, raw = await self.intercept.hold(flow, "request")
            if action == "drop":
                self._drop(flow)
                return
            if raw:
                original = (flow.request.method, flow.request.path, _headers(flow.request), _content(flow.request))
                try:
                    icpt.apply(flow, "request", raw, self.gate)
                except ValueError as e:
                    self._refuse(flow, str(e))
                    return
                self._save_original(flow, *original)
                flow.metadata["bk_tool"] = "proxy-edited"
            self._mark(flow)              # the marker goes back on even if it was edited away
            if self.gate.paused:
                self._block(flow)
                return
        if self.gate is not None:                 # a rule or your own edit may have changed where it is going
            req = flow.request
            named = self.gate.names_excluded([req.host, req.pretty_host, req.authority], req.path) or \
                self.gate.aims_at_excluded(req.pretty_host, "\n".join(["GET %s HTTP/1.1" % req.path] + ["%s: %s" % h for h in req.headers.items(multi=True)]))
            if named:
                self._outside_block(flow, "It points to %s, which is on your list of hosts never to touch." % named)
                return
            why = self.gate.browser_block(req.pretty_host, req.path)
            if why:
                self._outside_block(flow, why)
                return
        if self._paced(flow.request.pretty_host):
            if not await self.gate.wait_async(flow.request.pretty_host):       # paused, or another program, while it waited
                self._block(flow)
                return
        flow.metadata["bk_sent"] = time.time()    # when it really left, after any wait: the pace check reads this

    def _rules_apply(self, flow, side):
        req = flow.request
        if self.rules is None or self.gate is None or not self.gate.defined() or not self.gate.in_scope(req.pretty_host, req.path):
            return []
        msg = req if side == "req" else flow.response
        if msg is None or _streamed(msg):
            return []
        return self.rules.apply(msg, side, req.pretty_host, req if side == "req" else None)

    def _mark(self, flow):
        marker = (self.gate.marker if self.gate is not None else "") or self.marker
        if not marker:
            return
        header = marker_header(marker)
        if header:
            # a header of its own names the researcher, so it goes only to the program's hosts
            if self.gate is None or not self.gate.defined() or self.gate.in_scope(flow.request.pretty_host):
                if flow.request.headers.get(header[0]) != header[1]:
                    flow.request.headers[header[0]] = header[1]
            return
        ua = flow.request.headers.get("User-Agent", "")
        if marker not in ua:
            flow.request.headers["User-Agent"] = (ua + " " + marker).strip()

    def _drop(self, flow):
        """You chose Drop: the browser gets an error and nothing goes out."""
        flow.metadata["bk_tool"] = "proxy-dropped"
        try:
            if flow.killable:
                flow.kill()
                return
        except Exception:
            pass
        from mitmproxy import http
        flow.response = http.Response.make(502, "Dropped in the proxy.".encode("utf-8"), {"Content-Type": "text/plain; charset=utf-8"})

    def _refuse(self, flow, why):
        from mitmproxy import http
        flow.metadata["bk_tool"] = "proxy-blocked"
        flow.response = http.Response.make(400, ("The changed version was not sent. " + why).encode("utf-8"),
                                           {"Content-Type": "text/plain; charset=utf-8"})

    def _save_original(self, flow, method, path, headers, body):
        req = flow.request
        self.history.save(flow.id + "-orig", "proxy-original", method, req.scheme, req.pretty_host, req.port, path,
                          getattr(req, "http_version", ""), headers, body,
                          error="Replaced by your changed version before it was sent.", ts=getattr(req, "timestamp_start", None) or time.time())

    def _outside_block(self, flow, why):
        from mitmproxy import http
        flow.metadata["shrike_local"] = True
        flow.response = http.Response.make(403, ("The proxy stopped the request. " + why).encode("utf-8"),
                                           {"Content-Type": "text/plain; charset=utf-8"})
        self.history.save_outside(flow.request.method, flow.request.scheme, flow.request.pretty_host, flow.request.path, 0)

    @staticmethod
    def _block(flow):
        from mitmproxy import http
        flow.response = http.Response.make(503, "All traffic is paused in the proxy.".encode("utf-8"),
                                           {"Content-Type": "text/plain; charset=utf-8"})

    async def response(self, flow):
        if flow.metadata.get("shrike_local"):
            return
        self._save(flow)          # history keeps the page exactly as the server sent it
        try:
            self._rules_apply(flow, "resp")
        except Exception:
            pass
        if (self.intercept is not None and flow.response is not None and not _streamed(flow.response)
                and flow.metadata.get("bk_tool") not in ("proxy-blocked", "proxy-dropped")
                and self.intercept.wants(flow, self.gate, "response")):
            action, raw = await self.intercept.hold(flow, "response")
            if action == "drop":
                self._drop(flow)
                return
            if raw:
                try:
                    icpt.apply(flow, "response", raw, self.gate)
                    self._save(flow, uid=flow.id + "-resp", tool="response-edited")
                except ValueError:
                    pass              # checked before it was accepted; if it still fails the original goes through
        try:
            self._dom_inject(flow)
        except Exception:
            pass                  # never break a page because of the agent

    # -- DOM-spion ------------------------------------------------------
    def _dom_local(self, flow):
        from mitmproxy import http
        flow.metadata["shrike_local"] = True
        req, path = flow.request, flow.request.path.split("?")[0]
        on = self.dom is not None and self.gate is not None and self.gate.defined() and self.gate.in_scope(req.pretty_host) and self.dom_settings.get()["enabled"]
        if on and req.method == "GET" and path == domwatch.AGENT_PATH:
            canary = self.dom_settings.get()["canary"]
            flow.response = http.Response.make(200, domwatch.agent_js(canary), {
                "Content-Type": "application/javascript; charset=utf-8", "Cache-Control": "no-store"})
            return
        if on and req.method == "POST" and path == domwatch.LOG_PATH:
            try:
                raw = net.content(req)[:domwatch.MAX_POST]
                report = json.loads(raw.decode("utf-8", "replace"))
                if isinstance(report, dict):
                    # where it came from is read from the request: the page itself could write any name
                    report["origin"] = origin = _origin(req)
                    if not str(report.get("page") or "").startswith((origin + "/", origin + "?", origin + "#")):
                        report["page"] = origin + "/"
                    (self.dom.dom_add if self.dom is self.history else self.dom.add)(report)
            except Exception:
                pass
            flow.response = http.Response.make(204, b"", {"Cache-Control": "no-store"})
            return
        flow.response = http.Response.make(404, b"", {"Content-Type": "text/plain"})

    def _dom_page(self, *args):
        (self.dom.dom_page if self.dom is self.history else self.dom.page_status)(*args)

    def _dom_inject(self, flow):
        if self.dom is None or self.gate is None or self.gate.paused or not self.gate.defined():
            return
        req, resp = flow.request, flow.response
        if resp is None or _streamed(resp) or not (200 <= resp.status_code < 300):
            return
        if not resp.headers.get("Content-Type", "").lower().startswith("text/html"):
            return
        dest = req.headers.get("Sec-Fetch-Dest", "document").lower()
        if dest not in ("document", "iframe", "frame", "embed", "object"):
            return
        if not self.gate.in_scope(req.pretty_host, req.path):
            return
        st = self.dom_settings.get()
        if not st["enabled"]:
            return
        origin = _origin(req)
        page = origin + req.path
        ok, nonce, note = domwatch.csp_check(resp.headers.get_all("Content-Security-Policy"))
        if not ok:
            self._dom_page(page, origin, "blocked by CSP", note)
            return
        body = net.content(resp)
        if not body or len(body) >= net.MAX_UNPACKED:      # a page that was cut off is left as it came
            return
        resp.set_content(domwatch.inject(body, st["canary"], nonce))
        self._dom_page(page, origin, "injected", note)

    def error(self, flow):
        self._save(flow)

    def websocket_message(self, flow):
        m = flow.websocket.messages[-1]
        if m.from_client and self.gate is not None and (self.gate.paused or self.gate.browser_block(flow.request.pretty_host, flow.request.path)):
            m.drop()              # a connection that was open before you pressed Pause, or before the host became an exception
            return
        content = m.content if isinstance(m.content, bytes) else str(m.content).encode("utf-8")
        self.history.save_ws(flow.id, m.from_client, m.is_text, content, getattr(m, "timestamp", None))

    # -----------------------------------------------------------------
    def _save(self, flow, uid=None, tool=None):
        req, resp = flow.request, flow.response
        if self.gate is not None and not self.gate.record(req.pretty_host, req.path):
            try:     # outside the chosen scope: passed through; only where it went is noted
                self.history.save_outside(req.method, req.scheme, req.pretty_host, req.path,
                                          resp.status_code if resp is not None else None,
                                          getattr(req, "timestamp_start", None) or time.time())
            except Exception:
                pass
            return
        dur, sent = None, flow.metadata.get("bk_sent")
        if resp is not None and getattr(resp, "timestamp_end", None) and getattr(req, "timestamp_start", None):
            dur = resp.timestamp_end - (sent if sent and sent <= resp.timestamp_end else req.timestamp_start)
        more = {}
        if self.profile_of:
            name = self.profile_of(flow)
            if name:
                more["profile"] = name
        self.history.save(
            uid or flow.id, tool or flow.metadata.get("bk_tool", "proxy"), req.method, req.scheme, req.pretty_host, req.port, req.path,
            getattr(req, "http_version", ""), _headers(req), _content(req),
            status=resp.status_code if resp is not None else None,
            resp_headers=_headers(resp) if resp is not None else None,
            resp_body=_content(resp) if resp is not None else None,
            resp_len=(_declared_len(resp) or -1) if resp is not None and _streamed(resp) else None,
            duration=dur, error=flow.error.msg if getattr(flow, "error", None) else "",
            **more,
            ts=sent or getattr(req, "timestamp_start", None) or time.time())
