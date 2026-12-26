"""Ways past the safety checks, each tried the way an attacker would."""
import base64, json, os, re, subprocess, sys, tempfile, time, unittest
import _setup  # noqa: F401
from shrike import instances
from shrike.ab import runner as ab
from shrike.chat import consent, control, runner
from shrike.insight import builds
from shrike.poc import callback, server as poc
from shrike.proxy import scrub, slowre
from shrike.proxy.rules import Rules
from shrike.radar import brief
from shrike.repeater import h2raw, rawsend, sender
from shrike.scope import gate
from shrike.scope.gate import Gate
from shrike.workspace.masking import Masker


def _within(seconds, f, *a):
    """The result, or a failure if it takes too long. A pattern that has begun cannot be stopped, so it runs in a process of its own elsewhere."""
    t = time.time(); got = f(*a)
    assert time.time() - t < seconds, "%s took %.1f s" % (getattr(f, "__name__", f), time.time() - t)
    return got


class Freezes(unittest.TestCase):
    """Text a hostile page can send, that once stopped the whole program."""
    def test_dom_monitor(self):
        code = ("import sys; sys.path.insert(0, %r)\nfrom shrike.proxy import domwatch as d\n"
                "for b in (b'<!---->' * 60 + b'<p>', b'<!---->' * 200000, b'<!-- ' * 200000, b' ' * 900000, b'<!-- x --> ' * 50 + b'<!doctypf'): d.inject(b, 'bk12345')\n"
                "a = d.inject(b' <!-- a --><!--b-->\\n<!DOCTYPE html><p>x', 'bk12345'); assert a.startswith(b' <!-- a --><!--b-->\\n<!DOCTYPE html><script'), a") % os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=20, env=dict(os.environ)); self.assertEqual(r.returncode, 0, r.stderr)

    def test_access_test_and_masking(self):
        f = lambda text: _within(3, ab._telling, text)
        for text in ("a" * 300000, "a-" * 150000, "a@" * 150000, "a.a@a." * 50000): f(text)
        self.assertIn("anna.b+c@mail.example.com", f("x anna.b+c@mail.example.com y")); self.assertIn("order-48213", f("your order-48213 is"))
        for text in ("/i/" + "Z" * 500000, "/i/" + "aZ" * 200000, "/verify/" + "Zz" * 200000): _within(6, Masker().clean, text)
        self.assertEqual(ab._json("[" * 200000), (False, None))

    def test_uploads(self):
        part = b'--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n--b--\r\n'
        self.assertEqual(scrub.mask_body(part), (part.replace(b"hunter2", b"[masked]"), True))
        for tail in (b"", b"\r\n--b"): _within(6, scrub.mask_body, b"--b\r\n" + b'form-data; name="a"\r\n\r\n' * 40000 + tail)

    def test_watched_scripts(self):
        for t in ('x.get("' + '\\<' * 400, '.patch(\n"' * 40000, "__vite__mapDeps([" * 40000, "m.f=[" * 40000):
            _within(20, builds.analyse, {"a.js": t}); _within(6, builds.norm_code, t)
        self.assertEqual(builds.analyse({"a.js": """x.post( "/api/a/b",1);y.get(`/v1/${id}/z`);q.put('no route')"""})[0], {"POST /api/a/b", "GET /v1/{}/z"})
        self.assertEqual(builds.norm_code("__vite__mapDeps([0,1])m.f=[2,3]"), builds.norm_code("__vite__mapDeps([5])m.f=[9]"))
        cfg = {"allowed_hosts": ["a.example.com"]}
        got = builds.discover_and_fetch(None, "https://a.example.com/", '<script src="/x.js?v=1"></script><link href=\'y.mjs\'><link href="z.css">' + "src='" + ".js?" * 100000 + "'", cfg, [])[1]
        self.assertEqual(got, ["https://a.example.com/x.js", "https://a.example.com/y.mjs"])

    def test_program_pages_and_long_rows(self):
        self.assertEqual(brief.plain("a<script>x</script>b<STYLE a=1>y</style><li class=q>c"), ["ab- c"])
        _within(6, brief.plain, "<script" * 50000)
        self.assertIsNone(gate.parse_target("<" * 500000)); self.assertEqual(gate.parse_path("a." * 250000), "")
        with self.assertRaises(ValueError): gate.host_rows(["a" * 3000 + ".com"])


class SafetyNet(unittest.TestCase):
    """What an agent in YOLO mode still has to ask about."""
    def setUp(self):
        self.g = Gate(); self.g.activate("p", "x", "X", "", [("*.example.com", "website")]); self.g.update({"exclude": ["no.example.com"]})
        self.ask = lambda f, **k: control.locked(self.g, "control", {"function": f, "fields": k, "change": True})[1]

    def test_a_new_session_keeps_the_pause(self):
        for paused in (True, False):
            name = "Pause%d" % paused; instances.prepare(name, {"active": None, "paused": paused})
            with open(os.path.join(instances.FOLDER, name, "scope.json"), encoding="utf-8") as f: self.assertIs(json.load(f)["paused"], paused)

    def test_script_hosts(self):
        self.assertIn("cdn.evil.org", self.ask("watch/add", pages="https://a.example.com/", hosts="b.example.com\ncdn.evil.org"))
        self.assertIn("no.example.com", self.ask("watch/add", pages="https://a.example.com/", hosts="no.example.com"))
        self.assertEqual(self.ask("watch/add", pages="https://a.example.com/", hosts="b.example.com"), "")

    def test_the_test_browser(self):
        mine = "http://127.0.0.1:%d/u/x.html" % poc.STATE["port"]
        for url in ("https://victim.org/x", "https://no.example.com/", "https://evil.org\\@a.example.com/", "https://x@a.example.com/", "https://a.example.com\t.evil.org/",
                    "http://127.0.0.1:8080/", "http://[::1", "", mine):
            self.assertTrue(self.ask("poc/open", url=url), url)
        self.assertEqual(self.ask("poc/open", url="https://a.example.com/login?next=/x@y"), "")
        self.g.update({"strict": True}); self.assertEqual(self.ask("poc/open", url=mine), "")

    def test_nothing_is_pushed_out_of_sight(self):
        self.g.update({"exclude": ["very-long-name-%03d.example.com" % i for i in range(300)], "strict": True, "rate": 2})
        what = self.ask("scope", exclude=[], strict=False, rate=90)
        for word in ("and 292 more", "strict mode", "speed limit"): self.assertIn(word, what)
        with self.assertRaises(ValueError): consent.check(self.g, "control", {"a": "b"}, wait=0, what="x" * 4000, kind="change")
        self.assertFalse(self.g.d["ai_ask"])


class FileRules(unittest.TestCase):
    def test_the_field_that_is_checked_is_the_one_that_is_used(self):
        rule = runner.file_rule
        for tool, given in (("NotebookEdit", {"file_path": "ok.ipynb", "notebook_path": ".claude/settings.json"}), ("NotebookEdit", {"file_path": "ok.ipynb"}),
                            ("Glob", {"file_path": "ok", "path": runner.WORK, "pattern": "*"}), ("Grep", {"file_path": "ok", "path": "."}),
                            ("Read", {"path": "ok.md"}), ("Write", {}), ("Read", {"file_path": ["ok.md"]})):
            self.assertEqual(rule(tool, given), "no", (tool, given))
        for tool, given in (("NotebookEdit", {"notebook_path": "ok.ipynb"}), ("Glob", {"pattern": "**/*.md"}), ("Glob", {"pattern": "*.md", "path": "sub"}), ("Read", {"file_path": "ok.md"})):
            self.assertEqual(rule(tool, given), "yes", (tool, given))

    def test_patterns_that_leave_the_folder(self):
        for p in ("/etc/*", "\\\\server\\x\\*", "~/x/*", "C:/Users/*", "C:x*", "../*", "\\x"):
            self.assertEqual(runner.file_rule("Glob", {"pattern": p}), "no", p)

    def test_settings_of_other_programs_are_refused_everywhere(self):
        for p in ("~/.claude/settings.json", "~/.claude/CLAUDE.md", "~/.gitconfig"):
            for tool in ("Write", "Edit"):
                self.assertEqual(runner.file_rule(tool, {"file_path": p}), "no", p)

    def test_no_git_repository_can_be_planted(self):
        for p in ("HEAD", "config", "objects/x", "refs/heads/x", "hooks/post-checkout", "CONFIG", "hooks./x"):
            for base in (runner.WORK, runner.NOTES):
                self.assertEqual(runner.file_rule("Write", {"file_path": os.path.join(base, p)}), "no", p)
        self.assertEqual(runner.file_rule("Write", {"file_path": "acme/config-notes.md"}), "yes")


class Masking(unittest.TestCase):
    def test_more_names(self):
        for name in ("pw", "psw", "key", "kennwort", "securityAnswer", "ssn", "contraseña", "lösenord", "wachtwoord", "senha", "hasło", "mdp"):
            for text in (json.dumps({name: "Hemligt99x"}, ensure_ascii=False), '{"%s": "Hemligt99x"}' % name):
                self.assertNotIn("Hemligt99x", Masker().clean(text), name)
        self.assertNotIn("123456789", Masker().clean('{"ssn": 123456789}'))
        for ordinary in ('{"key": "settings"}', '{"key": "name"}', '{"width": 200}', '{"power": "on"}'):
            self.assertEqual(Masker().clean(ordinary), ordinary)

    def test_inside_base64(self):
        inner = json.dumps({"user": "anna", "password": "Sommar2026!"})
        once = base64.b64encode(inner.encode()).decode()
        twice = base64.b64encode(json.dumps({"data": once}).encode()).decode()
        for packed in (once, once.rstrip("="), base64.urlsafe_b64encode(inner.encode()).decode(), twice):
            for text in (packed, "data=" + packed, json.dumps({"payload": packed})):
                self.assertNotIn(packed.rstrip("="), Masker().clean(text), text)
        plain = base64.b64encode(b'{"page": 2, "sort": "newest", "open": true}').decode()
        self.assertEqual(Masker().clean(plain), plain)

    def test_a_large_page_is_still_quick(self):
        t = time.time(); Masker().clean("A" * 1_000_000 + " " + "abc/def+" * 60_000 + '{"a":"b"},' * 40_000)
        self.assertLess(time.time() - t, 15)


class NeverTouch(unittest.TestCase):
    def setUp(self):
        g = self.g = Gate(os.path.join(tempfile.mkdtemp(), "s.json"))
        g.activate("x", "t", "T", "https://x", [("*.example.com", "website")])
        g.update({"exclude": ["pay.example.com"], "marker": "BB-me", "rules_read": True}); self.assertTrue(g.permit_tool("app.example.com", "/")[0])
        self.assertTrue(g.excluded("pay.example.com"))

    def test_every_sender_looks_at_the_host_header(self):
        for host in ("pay.example.com", "PAY.example.com:443", "pay.example.com."):
            with self.assertRaises(sender.Blocked): h2raw.send_h2raw("https://app.example.com", "GET / HTTP/2\nHost: %s\n\n" % host, self.g, None)
            for lines in ("Host: " + host, "Host: app.example.com\nHost: " + host, "Host : " + host + "\nHost: app.example.com"):
                with self.assertRaises(sender.Blocked): rawsend.send_raw("https://app.example.com", "GET / HTTP/1.1\n%s\n\n" % lines, self.g, None)
                with self.assertRaises((sender.Blocked, ValueError)): sender.prepare("https://app.example.com", "GET / HTTP/1.1\n%s\n\n" % lines, self.g)
        self.assertEqual(self.g.names_excluded(["app.example.com", "", None]), "")

    def test_no_line_of_a_raw_request_reaches_an_exception(self):
        self.g.update({"exclude": ["pay.example.com", "app.example.com/logout"]})
        T, H = "https://app.example.com", "Host: app.example.com\n"
        bad = ["GET https://pay.example.com/ HTTP/1.1\n" + H, "GET //pay.example.com/x HTTP/1.1\n" + H, "GET / HTTP/1.1\n" + H + "Host: pay.example.com\n", "GET / HTTP/1.1\n" + H + " Host : pay.example.com\n",
               "GET / HTTP/1.1\n" + H + "X-Forwarded-Host: pay.example.com\n", "GET / HTTP/1.1\n" + H + "Forwarded: for=1.1.1.1;host=\"pay.example.com\"\n", "GET / HTTP/1.1\n" + H + "X-Original-URL: /logout\n",
               "GET / HTTP/1.1\n" + H + "X-A: b\rHost: pay.example.com\n", "GET /a%0d%0aHost:%20pay.example.com HTTP/1.1\n" + H, "GET /logout HTTP/1.1\n" + H, "GET /x/..%2flogout HTTP/1.1\n" + H]
        body = ["0\n\nGET / HTTP/1.1\nHost: pay.example.com\n\n", "0\n\nGET /logout HTTP/1.1\nX: ", "0\n\nGET https://pay.example.com/ HTTP/1.1\nX: ", "CONNECT pay.example.com:443 HTTP/1.1\n"]
        for raw in [b + "\n" for b in bad] + ["POST / HTTP/1.1\n" + H + "Transfer-Encoding: chunked\n\n" + b for b in body]:
            with self.assertRaisesRegex(sender.Blocked, "exceptions|out of scope", msg=raw): rawsend.send_raw(T, raw, self.g, None)
            two = raw.replace(" HTTP/1.1", " HTTP/2", 1)
            with self.assertRaisesRegex(sender.Blocked, "exceptions|out of scope", msg=two): h2raw.send_h2raw(T, two, self.g, None)
        for raw in bad[:4] + bad[4:7]:
            with self.assertRaises((sender.Blocked, ValueError), msg=raw): sender.prepare(T, raw + "\n", self.g)
        for ok in ("GET /account HTTP/1.1\n" + H + "\n", "POST /note HTTP/1.1\n" + H + "X-Path: a\n\nThe host pay.example.com is only mentioned"):
            self.assertEqual(self.g.aims_at_excluded("app.example.com", ok), "", ok)
        t = time.time(); self.assertTrue(self.g.aims_at_excluded("app.example.com", "".join("GET /%d HTTP/1.1\nHost: h%d.x\n" % (i, i) for i in range(5000)))); self.assertLess(time.time() - t, 3)
        sender.prepare(T, "POST /note HTTP/1.1\n" + H + "\nHost: pay.example.com in a normal body is only text", self.g)

    def test_a_rule_or_an_edit_cannot_send_the_browser_there(self):
        try:
            from mitmproxy.test import tflow
        except ImportError:
            self.skipTest("mitmproxy is not installed")
        import asyncio
        from shrike.proxy.history import History
        from shrike.proxy.recorder import Recorder
        self.g.update({"enforce": True})
        rules = Rules(); rules.save({"where": "req-header", "match": "Host: app.example.com", "replace": "Host: pay.example.com"})
        for on in (True, False):
            rules.toggle(1, on)
            f = tflow.tflow(); f.request.host = "app.example.com"; f.request.headers["Host"] = "app.example.com"; f.request.path = "/"
            r = Recorder(History(os.path.join(tempfile.mkdtemp(), "h.sqlite")), gate=self.g, rules=rules)
            asyncio.run(r.request(f))
            self.assertEqual(bool(f.response), on, f.response and f.response.content[:200])


class Addresses(unittest.TestCase):
    def test_no_line_breaks_in_a_redirect(self):
        for bad in ("https://a.example/\r\nSet-Cookie: a=1", "https://a.example/\n", "https://a.example/ b", "https://a.example/\t", "javascript:x"):
            self.assertIsNone(callback.WEB.fullmatch(bad), bad)
        self.assertTrue(callback.WEB.fullmatch("http://169.254.169.254/latest?x=%0d"))

    def test_the_key_never_leaves_this_computer(self):
        file = os.path.join(runner.HERE if hasattr(runner, "HERE") else os.path.dirname(runner.__file__), "mcp_server.py")
        for url in ("http://evil.example:9777", "http://127.0.0.1.evil.example:9777", "http://127.0.0.1:9777@example.com", "https://127.0.0.1:9777/x"):
            p = subprocess.run([sys.executable, file], input=b"", env=dict(os.environ, SHRIKE_URL=url), capture_output=True, timeout=30)
            self.assertIn(b"on this computer", p.stderr, url)


class SlowPatterns(unittest.TestCase):
    def tearDown(self): slowre.stop()

    def test_results(self):
        self.assertEqual(slowre.subn(r"(a+)b", r"\1c", ["aab x", "å\n"]), [("aac x", 1), ("å\n", 0)])
        with self.assertRaises(ValueError): slowre.subn("a", r"\9", ["a"])
        self.assertEqual(slowre.subn("a", "b", ["a"]), [("b", 1)])

    def test_a_slow_rule_is_stopped_and_switched_off(self):
        slowre.subn("a", "b", ["a"])
        r = Rules(); r.save({"where": "req-path", "match": r"(a+)+$", "replace": "x", "regex": True})
        class M: path = "/" + "a" * 60 + "!"; headers = {}
        t = time.time(); self.assertEqual(r.apply(M, "req", "h", path_holder=M), [])
        self.assertLess(time.time() - t, 6)
        self.assertFalse(r.view()[0]["on"]); self.assertIn("too long", r.view()[0]["note"])
        self.assertEqual(slowre.subn("a", "b", ["a"]), [("b", 1)])


if __name__ == "__main__":
    unittest.main()
