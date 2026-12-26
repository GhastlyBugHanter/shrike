"""The PoC server, the callback listener and the DOM monitor."""
import http.client
import json
import os
import socket
import tempfile
import unittest

import _setup  # noqa: F401
from shrike.poc import callback, server
from shrike.proxy import domwatch
from shrike.proxy.history import History


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ask(port, method, path, body=None, host=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(method, path, body, dict({"Host": host or "127.0.0.1:%d" % port}, **(headers or {})))
    r = c.getresponse(); data = r.read(); c.close()
    return r.status, dict((k.lower(), v) for k, v in r.getheaders()), data


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.db = os.path.join(self.tmp.name, "h.sqlite"); self.port = free_port()

    def tearDown(self):
        if self.srv: self.srv.shutdown(); self.srv.server_close()
        self.tmp.cleanup()


class Poc(Base):
    def setUp(self):
        super().setUp(); self.old, server.USER = server.USER, os.path.join(self.tmp.name, "poc"); self.srv = server.start(self.db, self.port, lambda host: host == "t.example")

    def tearDown(self):
        super().tearDown(); server.USER = self.old

    def test_pages_and_two_origins(self):
        for name in server.TEMPLATES:
            for host in ("127.0.0.1", "localhost"):
                self.assertEqual(ask(self.port, "GET", "/" + name, host="%s:%d" % (host, self.port))[0], 200)

    def test_other_host_names_are_refused(self):
        self.assertEqual(ask(self.port, "GET", "/catch.html", host="evil.example")[0], 403)
        self.assertEqual(ask(self.port, "POST", "/log", "{}", host="evil.example")[0], 404); self.assertEqual(server.log_rows(self.db), [])

    def test_log(self):
        ask(self.port, "POST", "/log", json.dumps({"page": "/x", "kind": "loaded", "data": {"a": 1}}), headers={"Origin": "https://t.example"})
        ask(self.port, "POST", "/log", "not json", headers={"Origin": "http://localhost:%d" % self.port})
        for bad in ({"Origin": "https://evil.example"}, {"Origin": "null"}, {"Origin": "http://127.0.0.1:1"}, {}):       # only the PoC pages, and hosts you test
            s, h, _ = ask(self.port, "POST", "/log", "{}", headers=bad); self.assertEqual(s, 403); self.assertNotIn("access-control-allow-origin", h)
        raw, first = server.log_rows(self.db)
        self.assertEqual((first["origin"], first["kind"], first["data"]), ("https://t.example", "loaded", '{"a": 1}')); self.assertEqual(raw["kind"], "raw")
        server.clear_log(self.db); self.assertEqual(server.log_rows(self.db), [])

    def test_own_files_stay_in_their_folder(self):
        server.write_file("mine.html", server.STARTER); self.assertIn(b"My PoC", ask(self.port, "GET", "/u/mine.html")[2])
        for bad in ("../x.html", "a/b.html", "x.exe", "", ".html", "..\\x.html"):
            with self.assertRaises(ValueError): server.write_file(bad, "x")
        self.assertEqual(ask(self.port, "GET", "/u/../h.sqlite")[0], 404); self.assertEqual(ask(self.port, "GET", "/%2e%2e/server.py")[0], 404)
        server.delete_file("mine.html"); self.assertEqual(server.files(), [])


class Callback(Base):
    def setUp(self):
        super().setUp(); self.told = []; self.srv = callback.start_listener(self.db, self.port, lambda t, m: self.told.append(m))

    def tearDown(self):
        super().tearDown(); callback._notify[0] = None

    def test_hit_names_its_test(self):
        t = callback.new_token(self.db, "webhook")
        self.assertEqual(ask(self.port, "POST", "/c/%s/x" % t, "hello", host="any.example", headers={"CF-Connecting-IP": "203.0.113.9"})[2], b"ok")
        ask(self.port, "GET", "/favicon.ico"); d = callback.view(self.db)
        self.assertEqual([(r["label"], r["ip"], r["body"]) for r in d["log"]], [(None, "127.0.0.1", ""), ("webhook", "203.0.113.9", "hello")])
        self.assertEqual(d["tokens"][0]["hits"], 1); self.assertEqual(self.told, ["Hit on %s (webhook) from 203.0.113.9" % t])

    def test_redirects_only_to_the_web(self):
        t = callback.new_token(self.db, "r")
        s, h, _ = ask(self.port, "GET", "/c/%s/r?to=https://x.example/a" % t); self.assertEqual((s, h["location"]), (302, "https://x.example/a"))
        s, h, _ = ask(self.port, "GET", callback.redirect_path(t, "http://127.0.0.1/")); self.assertEqual((s, h["location"]), (302, "http://127.0.0.1/"))
        self.assertEqual(ask(self.port, "GET", "/c/%s/r?to=file:///etc/passwd" % t)[0], 200)

    def test_own_answer(self):
        t = callback.new_token(self.db, "a"); callback.set_response(self.db, t, 201, "text/xml", "<a>{self}</a>")
        s, h, b = ask(self.port, "GET", "/c/%s/doc" % t); self.assertEqual((s, h["content-type"]), (201, "text/xml")); self.assertIn("/c/%s/doc" % t, b.decode())
        callback.set_response(self.db, t); self.assertEqual(ask(self.port, "GET", "/c/%s" % t)[2], b"ok")
        for bad in ((t, 99, "", "x"), ("nope-nope", 200, "", "x")):
            with self.assertRaises(ValueError): callback.set_response(self.db, *bad)

    def test_strangers_get_little(self):
        t = callback.new_token(self.db, "a"); callback.set_response(self.db, t, 200, "text/html", "<a href='{self}'>")
        for path in ("/c/notmine1/r?to=https://evil.example/", "/r?to=https://evil.example/", callback.redirect_path("notmine1", "https://evil.example/")):
            self.assertEqual(ask(self.port, "GET", path)[0], 200, path)
        b = ask(self.port, "GET", "/c/%s/'><script>1</script>" % t)[2]; self.assertNotIn(b"<script>", b); self.assertEqual(b.count(b"'"), 2)
        ask(self.port, "POST", "/c/notmine1", "x" * 5000); ask(self.port, "POST", "/c/" + t, "y" * 50000)
        log = callback.view(self.db)["log"]; self.assertEqual([len(r["body"]) for r in log[:2]], [callback.MAX_BODY, 512]); self.assertEqual(log[1]["token"], "")
        old, callback.MAX_STRANGERS = callback.MAX_STRANGERS, 3
        try:
            for _ in range(8): ask(self.port, "GET", "/noise")
        finally: callback.MAX_STRANGERS = old
        log = callback.view(self.db)["log"]; self.assertEqual(sum(not r["token"] for r in log), 3); self.assertEqual(sum(r["token"] == t for r in log), 2)      # noise never pushes out your own hits

    def test_odd_length_header_does_not_break_it(self):
        self.assertEqual(ask(self.port, "GET", "/", headers={"Content-Length": "abc"})[0], 200)


class Dom(unittest.TestCase):
    def test_csp(self):
        for csp, ok, nonce in (([], True, ""), (["script-src 'self'"], True, ""), (["script-src 'nonce-abc'"], True, "abc"), (["script-src https://cdn.example"], False, ""),
                               (["script-src 'nonce-a'", "script-src 'nonce-b'"], False, "a"), (["script-src 'strict-dynamic'"], False, "")):
            got = domwatch.csp_check(csp); self.assertEqual(got[:2], (ok, nonce), csp)

    def test_agent_goes_first(self):
        out = domwatch.inject(b"<!doctype html><html><head><title>x</title><script>1</script></head></html>", "canary1", 'n"><b>')
        self.assertLess(out.index(domwatch.AGENT_PATH.encode()), out.index(b"<title>")); self.assertNotIn(b"<b>", out)
        self.assertIn(b"canary1", domwatch.agent_js("canary1")); self.assertNotIn(b"__BK_CANARY__", domwatch.agent_js("canary1"))

    def test_log_counts_repeats(self):
        h = History(":memory:"); d = domwatch.DomLog(h.db)
        ev = [{"k": "loaded"}, {"k": "listener", "how": "onmessage", "src": "function(e){}", "at": ""}, {"k": "sink", "sink": "innerHTML", "value": "c", "canary": True}]
        for _ in range(2): d.add({"page": "https://a/x", "origin": "https://a", "top": True, "events": ev + ["junk"]})
        v = d.view(); self.assertEqual((v["pages"][0]["status"], v["listeners"][0]["hits"], v["events"][0]["hits"], v["events"][0]["canary"]), ("active", 2, 2, 1))
        self.assertEqual(d.view("https://b")["events"], []); d.clear(); self.assertEqual(d.view()["origins"], [])


if __name__ == "__main__":
    unittest.main()
