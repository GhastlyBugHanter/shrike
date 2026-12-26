"""Code watching, the background job and the encrypted tokens."""
import http.server
import json
import os
import tempfile
import threading
import time
import unittest

import _setup  # noqa: F401
from shrike import background, keystore, net
from shrike.insight import builds
from shrike.radar import service
from shrike.scope.gate import Gate

CODE = "x" * 60


class Site(http.server.BaseHTTPRequestHandler):
    pages, hits = {}, []

    def do_GET(self):
        self.hits.append((self.path, dict(self.headers)))
        status, body, extra = self.pages.get(self.path, (404, "", {}))
        self.send_response(status)
        for k, v in extra.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body.encode())

    def log_message(self, *a): pass


class Watching(unittest.TestCase):
    def setUp(self):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site); threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close); self.addCleanup(srv.shutdown)
        Site.pages, Site.hits = {}, []
        self.url = "http://127.0.0.1:%d" % srv.server_address[1]
        for p in (builds.SETTINGS,):
            if os.path.exists(p): os.remove(p)
        import shutil
        shutil.rmtree(builds.FOLDER, ignore_errors=True); shutil.rmtree(builds.REPORTS, ignore_errors=True)
        self.cfg = {"enabled": True, "title": "T", "program": "p:%s" % time.time(), "header": {"X-Bug": "me"}, "rate_per_s": 10, "hours": 2,
                    "entries": [self.url + "/"], "allowed_hosts": ["127.0.0.1"]}
        self.build("AAAAAAAA", 'a.get("/v1/orders");' + CODE)

    def build(self, name, code):
        Site.pages = {"/": (200, '<script src="/assets/app-%s.js"></script>' % name, {}),
                      "/assets/app-%s.js" % name: (200, 'import("./chunk-%s.js");%s' % (name, code), {}), "/assets/chunk-%s.js" % name: (200, 'b.post("/v1/pay");' + CODE, {})}

    def look(self, **k):
        Site.hits.clear(); return builds.run_target("t", self.cfg, **k)

    def test_a_new_build_is_seen_and_compared(self):
        said, reports = self.look(); self.assertIn("first copy saved, 2 files", said[0]); self.assertEqual(reports, [])
        self.assertEqual({h["X-Bug"] for _, h in Site.hits}, {"me"}); self.assertFalse(any("Cookie" in h for _, h in Site.hits))
        self.assertIn("no new code", self.look()[0][0]); self.assertEqual(len(Site.hits), 1)
        self.build("BBBBBBBB", 'a.get("/v1/orders");a.delete("/v1/admin/users");' + CODE)
        said, reports = self.look(); self.assertIn("NEW CODE", said[0])
        with open(os.path.join(builds.REPORTS, reports[0]), encoding="utf-8") as f: text = f.read()
        self.assertIn("`DELETE /v1/admin/users`", text); self.assertIn("API calls added (1)", text)
        from shrike.insight import coverage
        self.assertIn(reports[0], [r["name"] for r in coverage.build_reports()])

    def test_a_copy_that_was_moved_is_still_found(self):
        self.look(); p = os.path.join(builds.FOLDER, "t", "state.json")
        d = json.load(open(p)); k = next(iter(d)); d[k]["dir"] = "X:\\old\\data\\builds\\t\\" + d[k]["dir"]; json.dump(d, open(p, "w"))
        self.build("BBBBBBBB", 'a.put("/v2/x");' + CODE); self.assertEqual(len(self.look()[1]), 1)

    def test_it_stays_on_its_hosts(self):
        other = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site); self.addCleanup(other.server_close)
        for to in ("http://localhost:%d/x" % other.server_address[1], "file:///etc/passwd", "//evil.example/"):
            Site.pages["/"] = (302, "", {"Location": to}); said, _ = self.look()
            self.assertIn("not one of the hosts you allowed", said[0], to); self.assertEqual(len(Site.hits), 1)
        Site.pages["/"] = (302, "", {"Location": "/"}); self.assertIn("too many redirects", self.look()[0][0])
        Site.pages["/"] = (200, '<script src="https://cdn.example/app-12345678.js"></script>', {}); self.assertIn("stopped", self.look()[0][0]); self.assertEqual(len(Site.hits), 1)

    def test_it_stops_at_a_robot_check_and_a_private_address(self):
        Site.pages["/"] = (403, "<title>Just a moment...</title>", {}); self.assertIn("robot check", self.look()[0][0]); self.assertEqual(len(Site.hits), 1)
        net.ALLOW_LOCAL[0] = False
        try: self.assertIn("private network", self.look()[0][0]); self.assertEqual(Site.hits, [])
        finally: net.ALLOW_LOCAL[0] = True

    def test_rounds_due_paused_and_told(self):
        told = []; builds._save({"t": self.cfg, "off": dict(self.cfg, enabled=False)})
        self.assertEqual(list(builds.rounds(tell=lambda *a: told.append(a))), ["t"]); self.assertEqual(builds.rounds(), {})         # not due again
        self.build("BBBBBBBB", 'a.put("/v2/x");' + CODE); self.assertEqual(list(builds.rounds("t", tell=lambda *a: told.append(a))), ["t"])
        self.assertEqual(told[0][0], "New code: T"); self.assertEqual([r["name"] for r in builds.view()], ["off", "t"])
        with open(os.path.join(builds.SHARED, "scope.json"), "w") as f: json.dump({"paused": True, "active": {"platform": "p", "pid": self.cfg["program"][2:]}}, f)
        self.addCleanup(os.remove, os.path.join(builds.SHARED, "scope.json"))
        Site.hits.clear(); self.assertIn("paused", builds.rounds("t")["t"][0]); self.assertEqual(Site.hits, [])

    def test_adding_a_target(self):
        g = Gate(os.path.join(tempfile.mkdtemp(), "s.json")); g.activate("p", "o", "My Program!", "u", [("*.o.com", "web")])
        with self.assertRaisesRegex(ValueError, "confirm its rules"): builds.add(g, "", ["https://a.o.com"], [])
        g.update({"rules_read": True, "marker": "X-Bug-Bounty: me", "rate": 1, "exclude": ["no.o.com"]})
        for pages, hosts in ((["https://evil.com/"], []), (["https://no.o.com/"], []), ([], []), (["a.o.com"], ["no.o.com"]), (["a.o.com"], ["http://x"]), (["file:///x"], [])):
            with self.assertRaises(ValueError, msg=(pages, hosts)): builds.add(g, "", pages, hosts)
        self.assertEqual(builds.add(g, "", ["a.o.com"], ["cdn.net"]), "my-program"); t = builds.targets()["my-program"]
        self.assertEqual((t["header"], t["rate_per_s"], t["allowed_hosts"], t["entries"]), ({"X-Bug-Bounty": "me"}, 1, ["a.o.com", "cdn.net"], ["https://a.o.com/"]))
        builds.switch("my-program", False); self.assertFalse(builds.view()[0]["enabled"])


class Background(unittest.TestCase):
    def test_the_task(self):
        c = background._command(); self.assertIn("-m shrike background run --home", c["SHRIKE_BG_ARGS"]); self.assertTrue(os.path.isfile(c["SHRIKE_BG_EXE"]))
        for script in (background._ON, background._OFF): self.assertNotIn("%", script)           # nothing is pasted into the script
        if not background.supported():
            with self.assertRaisesRegex(RuntimeError, "cron"): background.turn(True)

    def test_a_round(self):
        old = service.cycle, builds.rounds; service.cycle, builds.rounds = lambda *a: [1, 2], lambda **k: {"t": []}
        try: self.assertEqual(background.run(), ["radar", "code: t"])
        finally: service.cycle, builds.rounds = old; net.ALLOW_LOCAL[0] = True
        self.assertEqual(background.last()["found"], 2)


class Tokens(unittest.TestCase):
    TEXT = "# note\r\n[hackerone]\r\nusername = me\r\ntoken = SeCrEt=1 2\r\n[intigriti]\r\ntoken =\r\n[other]\r\ntoken = stays\r\n"

    def setUp(self):
        self.path = os.path.join(service.ROOT, "config.ini"); self.old = keystore.BACKEND[0]
        with open(self.path, "w", newline="") as f: f.write(self.TEXT)

    def tearDown(self):
        keystore.BACKEND[0] = self.old; os.remove(self.path)

    def check(self):
        self.assertEqual(keystore.seal_file(self.path), 1); self.assertEqual(keystore.seal_file(self.path), 0)
        with open(self.path, newline="") as f: text = f.read()
        self.assertNotIn("SeCrEt", text); self.assertEqual([x for x in text.split("\r\n") if keystore.MARK not in x], [x for x in self.TEXT.split("\r\n") if "SeCrEt" not in x])
        cfg = service.load_config(); self.assertEqual((cfg["hackerone"]["token"], cfg["other"]["token"], cfg["hackerone"]["username"]), ("SeCrEt=1 2", "stays", "me"))

    def test_sealed_and_read_again(self):
        keystore.BACKEND[0] = lambda data, seal: data[::-1]; self.check()

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_with_windows_itself(self):
        self.check()

    def test_another_computer(self):
        keystore.BACKEND[0] = lambda data, seal: data[::-1]; keystore.seal_file(self.path)
        def no(data, seal): raise OSError("wrong account")
        keystore.BACKEND[0] = no; said, old = [], service.log
        service._told.clear(); service.log = said.append
        try: self.assertEqual(service.load_config()["hackerone"]["token"], "")
        finally: service.log = old; service._told.clear()
        self.assertEqual(len(said), 1); self.assertIn("Write it again", said[0])

    def test_a_broken_lock_changes_nothing(self):
        keystore.BACKEND[0] = lambda data, seal: b"junk"
        with self.assertRaises(OSError): keystore.seal_file(self.path)
        with open(self.path, newline="") as f: self.assertEqual(f.read(), self.TEXT)


if __name__ == "__main__":
    unittest.main()
