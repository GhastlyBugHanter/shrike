"""Rewrite rules: match and replace on traffic through the proxy, like Burp's "Match and replace".

Only traffic to in-scope hosts is touched. Request rules run before stop-and-edit, so a held request already
shows the rewritten version; the history stores what was actually sent. Response rules run after the history
has saved the server's own response, so the history keeps the original and only the browser sees the change.
Header rules work on whole "Name: value" lines: an empty match with a replacement adds a header, and a
replacement that leaves a line empty removes that header. The User-Agent marker always goes back on."""
import json
import os
import re
import threading

from .. import net
from . import slowre

WHERE = {"req-path": "Request path", "req-header": "Request headers", "req-body": "Request body",
         "resp-header": "Response headers", "resp-body": "Response body"}
MAX_RULES = 100
MAX_TEXT = 5 * 1024 * 1024


class Rules:
    def __init__(self, path=None):
        self.path, self.lock = path, threading.Lock()
        self.rules, self.hits, self._compiled = [], {}, []
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    self.rules = [r for r in json.load(f) if isinstance(r, dict)][:MAX_RULES]
            except (OSError, ValueError):
                self.rules = []
        self._compile()

    def _compile(self):
        out = []
        for r in self.rules:
            try:
                rx = re.compile(r["match"] if r.get("regex") else re.escape(r["match"])) if r.get("match") else None
            except re.error:
                rx = None
            out.append((r, rx))
        self._compiled = out

    def _save(self):
        self._compile()
        if self.path:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.rules, f, indent=2, ensure_ascii=False)
            os.replace(tmp, self.path)

    def view(self):
        with self.lock:
            return [dict(r, hits=self.hits.get(r["id"], 0)) for r in self.rules]

    def save(self, data):
        where = str(data.get("where") or "")
        if where not in WHERE:
            raise ValueError("Choose where the rule applies.")
        match, replace = str(data.get("match") or ""), str(data.get("replace") or "")
        regex = bool(data.get("regex"))
        if regex and match:
            try:
                re.compile(match)
            except re.error as e:
                raise ValueError("The pattern is not a valid regular expression: %s" % e)
        if not match and not (where.endswith("header") and replace):
            raise ValueError("Write what to match. Only header rules may have an empty match, which adds a header.")
        if not match and ":" not in replace:
            raise ValueError("A header to add must look like Name: value.")
        if "\n" in replace and where.endswith("header"):
            raise ValueError("A header rule can only replace with one line.")
        rule = {"on": data.get("on", True) is not False, "where": where, "match": match[:2000], "replace": replace[:20000],
                "regex": regex, "host": str(data.get("host") or "").strip().lower()[:200], "note": str(data.get("note") or "")[:200]}
        with self.lock:
            rid = int(data.get("id") or 0)
            if rid:
                for r in self.rules:
                    if r["id"] == rid:
                        r.update(rule)
                        break
                else:
                    raise KeyError("The rule does not exist.")
            else:
                if len(self.rules) >= MAX_RULES:
                    raise ValueError("At most %d rules." % MAX_RULES)
                rule["id"] = max([r["id"] for r in self.rules] + [0]) + 1
                self.rules.append(rule)
            self._save()
        return self.view()

    def toggle(self, rid, on):
        with self.lock:
            for r in self.rules:
                if r["id"] == rid:
                    r["on"] = bool(on)
            self._save()
        return self.view()

    def delete(self, rid):
        with self.lock:
            self.rules = [r for r in self.rules if r["id"] != rid]
            self.hits.pop(rid, None)
            self._save()
        return self.view()

    # -- applying (proxy thread) --------------------------------------------------------------
    def _active(self, side, host):
        with self.lock:
            return [(r, rx) for r, rx in self._compiled
                    if r.get("on") and r["where"].startswith(side) and (not r.get("host") or r["host"] in host)]

    def _subs(self, r, rx, texts):
        """[(new text, how many)]. Plain text is replaced here; a pattern of yours runs beside the proxy, with a time limit."""
        same = [(t, 0) for t in texts]
        if rx is None or not texts:
            return same
        if not r.get("regex"):
            return [rx.subn(lambda m: r["replace"], t) for t in texts]
        try:
            return slowre.subn(r["match"], r["replace"], texts)
        except slowre.TooSlow:
            with self.lock:
                r.update(on=False, note="Switched off by Shrike: the pattern took too long.")
                self._save()
            return same
        except (ValueError, OSError):
            return same

    def _sub(self, r, rx, text):
        return self._subs(r, rx, [text])[0]

    def apply(self, msg, side, host, path_holder=None):
        """side 'req' or 'resp'. Returns the ids of the rules that changed something."""
        changed = []
        for r, rx in self._active(side, host):
            n = 0
            w = r["where"]
            if w == "req-path" and path_holder is not None:
                new, n = self._sub(r, rx, path_holder.path)
                if n and new.startswith("/"):
                    path_holder.path = new
                else:
                    n = 0
            elif w.endswith("header"):
                lines = ["%s: %s" % (k, v) for k, v in msg.headers.items(multi=True) if not k.startswith(":")]
                if not r["match"]:
                    lines.append(r["replace"])
                    n = 1
                else:
                    out = []
                    for new, c in self._subs(r, rx, lines):
                        n += c
                        if new.strip():
                            out.append(new)
                    lines = out
                if n:
                    _set_headers(msg, lines)
            elif w.endswith("body"):
                raw = msg.raw_content or b""
                if not raw or len(raw) > MAX_TEXT:
                    continue
                try:
                    data = net.content(msg)
                    if len(data) >= net.MAX_UNPACKED:      # cut off: writing it back would lose the rest
                        continue
                    text = data.decode("utf-8")
                except (UnicodeDecodeError, ValueError):
                    continue
                new, n = self._sub(r, rx, text)
                if n:
                    msg.content = new.encode("utf-8")
            if n:
                changed.append(r["id"])
                with self.lock:
                    self.hits[r["id"]] = self.hits.get(r["id"], 0) + n
        return changed


def _set_headers(msg, lines):
    from mitmproxy.http import Headers
    fields = []
    for ln in lines:
        if ":" in ln:
            k, v = ln.split(":", 1)
            if k.strip():
                fields.append((k.strip().encode("latin-1", "replace"), v.strip().encode("latin-1", "replace")))
    msg.headers = Headers(fields)
