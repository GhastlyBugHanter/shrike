"""Agents outside Shrike: approved once by the user, YOLO mode, and the tool that reaches every function."""
import http.client, json, os, re, subprocess, sys, threading, time, unittest
import _setup  # noqa: F401
from shrike import access, app, guide
from shrike.chat import agents, connect, control, mcp_server
from shrike.proxy import service as proxy

APP = os.path.join(guide.HERE, "app.py")


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = app.Server(("127.0.0.1", 0), app.Handler); cls.port = cls.srv.server_address[1]
        app.Handler.cfg = app.Handler.cfg or {}; threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls): cls.srv.shutdown(); cls.srv.server_close()

    def setUp(self):
        self.wait, agents.WAIT = agents.WAIT, 0.2
        app.consent.WAIT, self.cwait = 0.3, app.consent.WAIT
        agents._seen.clear(); agents.yolo(False); agents._store({})
        proxy.GATE.d["ai_ask"] = []

    def tearDown(self): agents.WAIT = self.wait; app.consent.WAIT = self.cwait; agents.yolo(False); agents._store({}); proxy.GATE.d["ai_ask"] = []

    def post(self, path, body=None, key=None, agent="Helper"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        c.request("POST", path, json.dumps(body or {}), {"X-Shrike": "1", "X-Shrike-Key": key or access.tool_key(), "X-Shrike-Agent": agent, "X-Shrike-Process": "p1"})
        r = c.getresponse(); d = json.loads(r.read()); c.close(); return r.status, d

    def tool(self, name, agent="Helper", **args): return self.post("/api/chat/tool", {"name": name, "arguments": args}, agent=agent)
    def control(self, function, change=False, **fields): return self.tool("control", function=function, fields=fields, change=change)
    def mine(self, path, body): return self.post(path, body, key=access.WINDOW[0])


class Approval(Base):
    def test_asked_once_then_free(self):
        s, d = self.tool("status"); self.assertEqual(s, 400); self.assertIn("not approved yet", d["error"])
        a = agents.view()["agents"][0]; self.assertEqual((a["name"], a["may"], a["here"]), ("Helper", "", True)); self.assertEqual(agents.waiting(), 1)
        self.assertEqual(self.mine("/api/agents/decide", {"name": "Helper", "may": "all"})[0], 200)
        self.assertEqual(self.tool("status")[0], 200); self.assertEqual(agents.waiting(), 0)
        self.assertEqual(self.tool("status", agent="Other")[0], 400)                         # each agent is its own question
        s, d = self.tool("repeater_send", target="https://a.example.com", raw="GET / HTTP/1.1\n\n")
        self.assertNotIn("The user", d.get("error", "")); self.assertFalse(proxy.GATE.d["ai_ask"])         # stopped by the scope, not by a question
        self.mine("/api/agents/decide", {"name": "Helper", "may": "ask"})
        self.assertIn("The user has to say yes", self.tool("repeater_send", target="https://a.example.com", raw="GET / HTTP/1.1\n\n")[1]["error"])
        self.assertIn("Helper wants to send", proxy.GATE.d["ai_ask"][0]["text"])
        self.mine("/api/agents/decide", {"name": "helper", "may": "no"}); agents.yolo(True, "yolo")
        self.assertIn("disconnected", self.tool("status")[1]["error"])                       # stays out in YOLO mode too

    def test_an_answer_while_it_waits(self):
        agents.WAIT = 5; threading.Timer(0.4, lambda: agents.decide("Helper", "all")).start()
        self.assertEqual(self.tool("status")[0], 200)

    def test_only_the_window_decides(self):
        for path, body in (("/api/agents/decide", {"name": "Helper", "may": "all"}), ("/api/agents/yolo", {"on": True, "word": "YOLO"}), ("/api/scope/answer", {"id": 1, "yes": True})):
            self.assertEqual(self.post(path, body)[0], 403)
        self.assertEqual(self.mine("/api/agents/yolo", {"on": True})[0], 400); self.assertEqual(self.mine("/api/agents/yolo", {"on": True, "word": "yes"})[0], 400); self.assertFalse(agents.YOLO["on"])

    def test_names_cannot_fool_the_reader(self):
        self.assertEqual(agents.clean("Good%0A%E2%80%AEevil" + "x" * 90)[:8], "Goodevil"); self.assertEqual(len(agents.clean("x" * 90)), 50); self.assertEqual(agents.clean(""), agents.NAMELESS)


class Yolo(Base):
    def setUp(self): super().setUp(); agents.decide("Helper", "all")
    def on(self): self.assertEqual(self.mine("/api/agents/yolo", {"on": True, "word": "yolo"})[0], 200)

    def test_off_means_off(self):
        s, d = self.control("scope", True, paused=False); self.assertEqual(s, 400); self.assertIn("needs YOLO mode", d["error"])
        self.assertIn("history/scrub", self.tool("control_list")[1]["text"])

    def test_the_whole_program_except_deleting_and_its_own_rights(self):
        self.on(); self.assertEqual(self.tool("status", agent="New one")[0], 200)
        self.assertEqual(self.control("scope", True, rate=3.5, paused=True)[0], 200); self.assertEqual((proxy.GATE.d["rate"], proxy.GATE.d["paused"]), (3.5, True))      # stricter is free
        proxy.GATE.update({"paused": False, "rate": 5})
        self.assertIn("rows", json.loads(self.control("proxy/flows", limit=5)[1]["text"]))
        self.assertTrue(any("used scope in YOLO mode" in x["text"] for x in proxy.GATE.d["ai_log"]))
        for name in sorted(control.CLOSED) + ["../scope", "scope?x=1", "/api/agents/yolo", "nothing"]: self.assertEqual(self.control(name, True)[0], 400, name)
        s, d = self.control("repeater/delete", True, id=1); self.assertEqual(s, 400); self.assertIn("The user has to say yes", d["error"]); self.assertIn("wants to do this: delete", proxy.GATE.d["ai_ask"][0]["text"])
        proxy.GATE.answer(proxy.GATE.d["ai_ask"][0]["id"], True); self.assertIn("Unknown request", self.control("repeater/delete", True, id=1)[1]["error"])
        self.assertIn("say yes", self.control("repeater/delete", True, id=1)[1]["error"])                           # one yes, one deletion
        for act in ("delete", "mask", "shrink", "archive"): self.assertIn("say yes", self.control("history/scrub", True, action=act, confirm="DELETE")[1]["error"])
        self.assertIn("say yes", self.control("locks/remove", True, name="x", confirm="UNLOCK")[1]["error"])
        self.mine("/api/agents/yolo", {"on": False}); self.assertEqual(self.control("status")[0], 400); self.assertEqual(self.tool("status", agent="New one")[0], 400)

    def test_the_safety_net_stays(self):
        g = proxy.GATE; g.activate("p", "x", "X", "https://x", [("*.example.com", "website")]); g.update({"exclude": ["no.example.com"], "marker": "old", "strict": True, "rate": 2, "paused": True}); self.on()
        self.addCleanup(g.clear) if hasattr(g, "clear") else None
        before = lambda: {k: g.d[k] for k in ("include", "exclude", "allow", "strict", "rate", "paused", "passthrough", "pace_per", "rules_read")}; was = before()
        for call in (lambda: self.tool("resume"), lambda: self.tool("scope_change", rate=9), *[lambda f=f: self.control("scope", True, **f) for f in (
                {"include": ["evil.org"]}, {"include": "evil.org"}, {"exclude": []}, {"strict": False}, {"rate": 50}, {"rate": "50"}, {"paused": False}, {"paused": 0}, {"allow": ["cdn.org"]}, {"passthrough": ["a.org"]},
                {"pace_per": "host"}, {"rules_read": True}, {"ai": {"resume": True}}, {"marker": "m", "include": ["evil.org"]})],
                lambda: self.control("brief/paste", True, text="x"), lambda: self.control("instances/adopt", True, name="x", folder="C:/x")):
            s, d = call(); self.assertEqual(s, 400, d); self.assertIn("The user has to say yes", d["error"]); self.assertEqual(before(), was)
        self.assertEqual({x["kind"] for x in g.d["ai_ask"]}, {"change"})
        for f in ({"exclude": "a.org"}, {"exclude": ["a%d.x" % i for i in range(600)]}, {"exclude": {"no.example.com": 1}}, {"exclude": [["no.example.com"]]}, {"exclude": ["a%d.x" % i for i in range(3000)] + ["no.example.com"]}, {"include": [["evil.org"]]}, {"passthrough": ["b.org"], "exclude": None}):
            self.assertEqual(self.control("scope", True, **f)[0], 400); self.assertEqual(before(), was)
        self.assertEqual(self.control("scope", True, exclude="no.example.com\nmore.example.com")[0], 200); self.assertTrue(g.excluded("no.example.com")); g.update({"exclude": ["no.example.com"]})
        self.assertEqual(self.control("scope", True, exclude=["a%d.x" % i for i in range(600)] + ["no.example.com"])[0], 200); self.assertTrue(g.excluded("no.example.com")); g.update({"exclude": ["no.example.com"]})
        g.d["ai_ask"] = []; d = json.loads(self.tool("scope_change", add=["evil.org"], marker="new")[1]["text"])
        self.assertEqual((d["include"], d["marker"]), ([], "new")); self.assertIn("evil.org", d["waiting_for_user"][0]); self.assertEqual([x["kind"] for x in g.d["ai_ask"]], ["hosts"])
        self.assertEqual(self.control("scope", True, include=["app.example.com"], exclude=["no.example.com", "x.example.com"])[0], 200)       # listed by the program, and one more exception
        g.d["ai_ask"] = []; self.control("scope", True, paused=False); g.answer(g.d["ai_ask"][0]["id"], True); self.assertEqual(self.control("scope", True, paused=False)[0], 200); self.assertFalse(g.d["paused"])
        g.update({"ai": {"rate": True}}); self.assertEqual(self.control("scope", True, rate=3)[0], 200)                      # what you have ticked yourself is not asked about
        g.update({"ai": {"rate": False}, "include": [], "exclude": [], "marker": "", "strict": False, "rate": 5})

    def test_every_function_is_listed_or_closed(self):
        with open(APP, encoding="utf-8") as f: found = set(re.findall(r'"/api/([a-z0-9/-]*[a-z0-9])"', f.read()))
        self.assertEqual(found - set(control.READS) - set(control.CHANGES) - set(control.DELETES) - control.CLOSED, set())
        self.assertEqual((set(control.READS) | set(control.CHANGES) | set(control.DELETES)) - found, set())
        for n in set(control.CHANGES): self.assertFalse(re.search(r"delete|clear$|remove|reset|scrub", n) and n != "scope/clear", n)
        self.assertFalse(set(control.CHANGES) & set(control.DELETES)); self.assertFalse(control.CLOSED & (set(control.READS) | set(control.CHANGES) | set(control.DELETES)))


class Server(Base):
    def test_a_real_agent_shows_up_and_leaves(self):
        real = os.environ.get("SHRIKE_URL")
        env = dict(os.environ, SHRIKE_URL="http://127.0.0.1:%d" % self.port)
        code = "import sys; sys.path.insert(0, %r); from shrike import paths; paths.APP_PORT = %d; from shrike.chat import mcp_server as m; m.main()" % (os.path.join(_setup.ROOT, "src"), self.port)
        p = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
        say = lambda m: (p.stdin.write(json.dumps(m).encode() + b"\n"), p.stdin.flush(), json.loads(p.stdout.readline()))[2]
        try:
            say({"id": 1, "method": "initialize", "params": {"clientInfo": {"name": "claude-code", "version": "2.1"}}})
            end = time.time() + 10
            while not agents.view()["agents"] and time.time() < end: time.sleep(0.1)
            a = agents.view()["agents"][0]; self.assertEqual((a["name"], a["version"], a["here"], a["may"], a["calls"]), ("claude-code", "2.1", True, "", 0))
            self.assertTrue(say({"id": 2, "method": "tools/call", "params": {"name": "status"}})["result"]["isError"])
            agents.decide("claude-code", "all")
            self.assertFalse(say({"id": 3, "method": "tools/call", "params": {"name": "status"}})["result"]["isError"])
            p.stdin.close(); p.wait(15); self.assertFalse(agents.view()["agents"][0]["here"])
        finally: p.kill(); p.wait(); p.stdout.close()
        self.assertEqual(os.environ.get("SHRIKE_URL"), real)


if __name__ == "__main__":
    unittest.main()
