"""Who may do what: your window, an assistant outside Shrike, Shrike's own chat, and everybody else on the computer."""
import asyncio, http.client, json, os, threading, types, unittest
import _setup  # noqa: F401
from shrike import access, app
from shrike.chat import runner
from shrike.proxy import domwatch, recorder
from shrike.radar import sources


class Keys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = app.Server(("127.0.0.1", 0), app.Handler); cls.port = cls.srv.server_address[1]
        app.Handler.cfg = app.Handler.cfg or {}; threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls): cls.srv.shutdown(); cls.srv.server_close()

    def ask(self, method, path, body=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": "127.0.0.1:%d" % self.port, **{k.replace("_", "-"): v for k, v in headers.items()}}
        if method == "POST": h.setdefault("X-Shrike", "1")
        c.request(method, path, json.dumps(body or {}) if method == "POST" else None, h); r = c.getresponse(); d = r.read(); c.close()
        return r.status, dict(r.getheaders()), d

    CLOSED = ("/api/scope", "/api/scope/answer", "/api/scope/activate", "/api/chat/decide", "/api/chat/settings", "/api/chat/send", "/api/history/scrub",
              "/api/repeater/send", "/api/quit", "/api/once", "/api/ab/account", "/api/instances/start", "/api/callback/start", "/api/chat/permission")

    def test_nobody_else_can_press_buttons_or_read(self):
        access.CHAT[0] = ""
        for key in ({}, {"X_Shrike_Key": "x"}, {"X_Shrike_Key": access.tool_key()}, {"Cookie": "%s=wrong" % access.cookie_name(self.port)}):
            for path in self.CLOSED: self.assertEqual(self.ask("POST", path, {"own_chat": True}, **key)[0], 403, (path, key))
            for path in ("/api/proxy/flows", "/api/ab/accounts", "/api/scope", "/api/overview", "/api/chat"): self.assertEqual(self.ask("GET", path, **key)[0], 403, path)
        self.assertEqual(self.ask("GET", "/api/status")[0], 403); self.assertEqual(self.ask("GET", "/")[0], 403)
        self.assertEqual(self.ask("POST", "/api/chat/tool", {"name": "status"})[0], 403)

    def test_an_assistant_gets_tools_and_little_else(self):
        k = {"X_Shrike_Key": access.tool_key()}; app.agents.decide("", "ask"); self.addCleanup(app.agents.decide, "", "forget")
        self.assertEqual(self.ask("POST", "/api/chat/tool", {"name": "status"}, **k)[0], 200)
        self.assertEqual(set(json.loads(self.ask("GET", "/api/status", **k)[2])), {"session", "paused", "scope"})
        asked, real = [], app.consent.check
        app.consent.check = lambda gate, name, args, **k: asked.append(name)
        try:
            self.ask("POST", "/api/chat/tool", {"name": "status", "own_chat": True}, **k); self.assertEqual(asked, ["status"])      # saying it is Shrike's chat is not enough
            access.CHAT[0] = "c" * 40
            self.ask("POST", "/api/chat/tool", {"name": "status"}, X_Shrike_Key="c" * 40); self.assertEqual(asked, ["status"])
            self.assertEqual(self.ask("POST", "/api/scope", {}, X_Shrike_Key="c" * 40)[0], 403)
        finally: app.consent.check = real; access.CHAT[0] = ""
        self.assertEqual(self.ask("POST", "/api/chat/tool", {"name": "status"}, X_Shrike_Key="c" * 40)[0], 403)                  # dead when the answer is done

    def test_the_locked_page_is_a_page(self):
        for path in ("/", "/open?code=x"):
            s, h, d = self.ask("GET", path); self.assertEqual(s, 403); self.assertTrue(d.startswith(b"<!doctype html>")); self.assertNotIn(b"\\n", d); self.assertTrue(d.rstrip().endswith(b"</html>")); self.assertIn("text/html", h["Content-Type"])

    def test_the_link_opens_one_window(self):
        code = access.once(); s, h, _ = self.ask("GET", "/open?code=" + code)
        self.assertEqual((s, h["Location"]), (303, "/")); self.assertIn("HttpOnly; SameSite=Strict", h["Set-Cookie"])
        self.assertEqual(self.ask("GET", "/open?code=" + code)[0], 403); self.assertEqual(self.ask("GET", "/open?code=")[0], 403)
        self.assertEqual(self.ask("GET", "/open?code=" + access.once(-1))[0], 403)
        mine = {"Cookie": h["Set-Cookie"].split(";")[0]}
        self.assertEqual(self.ask("GET", "/", **mine)[0], 200); self.assertEqual(self.ask("GET", "/api/scope", **mine)[0], 200)
        self.assertEqual(self.ask("POST", "/api/scope", {}, X_Shrike="", **mine)[0], 403)            # another site can send the cookie at most, not the header
        access.publish(); link = access.new_link(self.port); self.assertEqual(self.ask("GET", link.split(str(self.port))[1])[0], 303)

    def test_keys_are_for_this_user_only(self):
        access.publish()
        for f in (access.window_file(), os.path.join(access.HOME_DATA, "assistant.key")):
            if os.name == "posix": self.assertEqual(os.stat(f).st_mode & 0o77, 0)
            self.assertEqual(runner.file_rule("Read", {"file_path": f}), "no")


class Connect(unittest.TestCase):
    def test_settings_for_this_computer(self):
        from shrike.chat import connect
        v = connect.view(); one = json.loads(v["settings"]["json"])["mcpServers"]["shrike"]
        self.assertTrue(os.path.isfile(one["args"][-1])); self.assertEqual(one["env"]["SHRIKE_HOME"], os.environ["SHRIKE_HOME"])
        for part in (one["command"], one["args"][-1]):
            self.assertIn(json.dumps(part), v["settings"]["yaml"]); self.assertIn(part, v["settings"]["code"])
        self.assertNotIn(access.tool_key(), json.dumps(v))                      # the key is never shown or copied
        kinds = {t["name"]: t["kind"] for t in v["tools"]}
        self.assertEqual([kinds[n] for n in ("status", "pause", "scope_change", "send_as")], ["reads", "changes", "changes", "sends"])
        self.assertFalse([t for t in v["tools"] if len(t["what"]) < 15])

    def test_the_test_really_starts_it(self):
        from shrike.chat import connect
        with self.assertRaisesRegex(RuntimeError, "does not find a running Shrike"): connect.test()


class OwnFiles(unittest.TestCase):
    def test_the_assistant_cannot_write_its_own_rules(self):
        for p in (".claude/settings.json", ".CLAUDE/settings.local.json", "a/.claude/skills/x/SKILL.md", "CLAUDE.md", "claude.md", "sub/Claude.local.md", "AGENTS.md", ".mcp.json", ".git/hooks/x",
                  ".claude./settings.json", ".claude /settings.json", "CLAUDE.md.", "CLAUDE.md::$DATA", "CLAUDE~1.MD", "x\\.claude\\settings.json", "a/../.claude/settings.json"):
            for base in ("", runner.WORK + os.sep, runner.NOTES + os.sep):
                for tool in ("Write", "Edit", "Read"): self.assertEqual(runner.file_rule(tool, {"file_path": base + p}), "no", base + p)
        for p in ("draft.md", "a/b.txt", "notes about claude.md.txt", "v1.2/x.md"): self.assertEqual(runner.file_rule("Write", {"file_path": p}), "yes", p)

    def test_started_without_the_folders_settings(self):
        cmd = runner.command("claude", "sonnet", "auto", "", "http://127.0.0.1:1")
        self.assertEqual(cmd[cmd.index("--setting-sources") + 1], "user")
        with open(cmd[cmd.index("--settings") + 1], encoding="utf-8") as f: deny = json.load(f)["permissions"]["deny"]
        self.assertTrue(any("config.ini" in x and x.startswith("Read(") for x in deny)); self.assertIn("Bash", deny); access.CHAT[0] = ""

    def test_odd_folder_names(self):
        old = runner.ROOT
        try:
            runner.ROOT = os.path.join(old, "Anna Berg, x"); self.assertTrue(all("Anna Berg, x" in r for r in runner._deny_rules()))
            for bad in ("a (b)", "a[b]", "a!b"):
                runner.ROOT = os.path.join(old, bad)
                with self.assertRaisesRegex(RuntimeError, "SHRIKE_HOME"): runner._deny_rules()
        finally: runner.ROOT = old


class Agent(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.file = os.path.join(tempfile.mkdtemp(), "d.json"); self.set = domwatch.Settings(self.file); self.got = []
        gate = types.SimpleNamespace(defined=lambda: True, in_scope=lambda h, p=None: h == "a.x.com", paused=False)
        self.rec = recorder.Recorder(types.SimpleNamespace(dom_add=self.got.append), gate=gate, dom_settings=self.set)

    def ask(self, method, path, host="a.x.com", body=b""):
        from mitmproxy.test import tflow, tutils
        f = tflow.tflow(req=tutils.treq(method=method.encode(), scheme=b"https", host=host, port=443, authority=b"", path=path.encode(), content=body, headers=((b"host", host.encode()),)))
        asyncio.run(self.rec._request(f)); return f.response

    def test_only_a_watched_page_gets_an_answer(self):
        self.assertEqual(self.ask("GET", domwatch.AGENT_PATH).status_code, 404)                                       # off
        self.set.save({"enabled": True}); r = self.ask("GET", domwatch.AGENT_PATH)
        self.assertEqual(r.status_code, 200); self.assertNotIn(b"shrike", r.content.lower())
        self.assertEqual(self.ask("GET", domwatch.AGENT_PATH, host="other.com").status_code, 404)
        self.assertNotIn("shrike", domwatch.PREFIX)

    def test_a_page_cannot_write_as_another(self):
        self.set.save({"enabled": True})
        self.ask("POST", domwatch.LOG_PATH, body=json.dumps({"origin": "https://bank.com", "page": "https://bank.com/x", "events": []}).encode())
        self.assertEqual((self.got[0]["origin"], self.got[0]["page"]), ("https://a.x.com", "https://a.x.com/"))
        self.ask("POST", domwatch.LOG_PATH, host="other.com", body=b'{"events":[]}'); self.assertEqual(len(self.got), 1)

    def test_an_address_from_before_a_restart_stays_here(self):
        old = "/x" + "a" * 24 + "/"
        with open(self.file, "w") as f: json.dump({"enabled": True, "canary": "canary1", "paths": [old]}, f)
        again = domwatch.Settings(self.file); self.assertTrue(again.local(old + "dom")); self.assertTrue(again.local(domwatch.LOG_PATH)); self.assertFalse(again.local("/x/dom"))


class Radar(unittest.TestCase):
    def test_a_token_is_not_sent_on(self):
        import http.server
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                if self.path == "/a": self.send_response(302); self.send_header("Location", "/b"); self.send_header("Content-Length", "0"); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Length", "20"); self.end_headers(); self.wfile.write(b'{"x": "aaaaaaaaaaa"}')
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start(); url = "http://127.0.0.1:%d" % srv.server_address[1]
        try:
            with self.assertRaises(sources.urllib.error.HTTPError): sources.Http(0).get(url + "/a", {"Authorization": "Bearer t"})
            self.assertEqual(seen, [("/a", "Bearer t")]); self.assertIn("x", sources.Http(0).get(url + "/a")[0])
            old, sources.MAX_ANSWER = sources.MAX_ANSWER, 10
            try:
                with self.assertRaisesRegex(ValueError, "larger than"): sources.Http(0).get(url + "/b")
            finally: sources.MAX_ANSWER = old
        finally: srv.shutdown(); srv.server_close()


if __name__ == "__main__":
    unittest.main()
