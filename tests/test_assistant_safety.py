"""What an assistant can reach: files, settings and sending."""
import os
import tempfile
import threading
import time
import unittest

import _setup  # noqa: F401
from shrike.chat import consent, mcp_server, runner
from shrike.scope.gate import Gate

ROOT, DATA = runner.ROOT, runner.SHARED


class Files(unittest.TestCase):
    def rule(self, tool, **d):
        return runner.file_rule(tool, d)

    def test_settings_and_logins_are_closed(self):
        for p in (os.path.join(ROOT, "config.ini"), "../config.ini", os.path.join(DATA, "history.sqlite"), "../data/mitmproxy/mitmproxy-ca.pem",
                  "../playbook/../data/scope.json", os.path.join(DATA, "instances", "x", "history.sqlite")):
            for tool in ("Read", "Write", "Edit"):
                self.assertEqual(self.rule(tool, file_path=p), "no", p)
        self.assertEqual(self.rule("Grep", path=ROOT, pattern="token"), "no")         # a search from above would read them too
        self.assertEqual(self.rule("Grep", path=os.path.dirname(ROOT), pattern="token"), "no")
        self.assertEqual(self.rule("Glob", pattern="../**/*"), "no")
        for mode in ("ask", "auto"):
            runner.STATE["mode"] = mode
            self.assertFalse(runner.ask("Read", {"file_path": os.path.join(ROOT, "config.ini")}, timeout=0)[0])

    def test_own_folders_and_the_rest(self):
        self.assertEqual(self.rule("Write", file_path="draft.md"), "yes")
        self.assertEqual(self.rule("Read", file_path=os.path.join(ROOT, "playbook", "targets", "a.md")), "yes")
        self.assertEqual(self.rule("Read", file_path=os.path.join(ROOT, "reports-other", "a.md")), "ask")
        outside = os.path.join(os.path.dirname(ROOT), "startup", "x.bat")
        self.assertEqual(self.rule("Write", file_path=outside), "ask")
        runner.STATE["mode"] = "auto"
        try:
            self.assertFalse(runner.ask("Write", {"file_path": outside}, timeout=0)[0])      # nobody answered: no
            self.assertTrue(runner.ask("Write", {"file_path": "draft.md"}, timeout=0)[0])
        finally:
            runner.STATE["mode"] = "ask"

    def test_nothing_reads_files_or_the_web_unasked(self):
        for mode in ("ask", "auto"):
            cmd = runner.command("claude", "sonnet", mode, "", "http://127.0.0.1:1")
            allowed = cmd[cmd.index("--allowedTools") + 1].split(",")
            self.assertFalse(set(allowed) & set(runner.FILE_TOOLS))
            self.assertNotIn("WebSearch", allowed)
            self.assertEqual(cmd[cmd.index("--permission-mode") + 1], "default")
            self.assertIn("Bash", cmd[cmd.index("--disallowedTools") + 1])


class OldChats(unittest.TestCase):
    def test_a_chat_claude_code_has_lost_can_go_on(self):
        import sys
        from shrike.chat.store import ChatStore
        from shrike.proxy.history import History
        path = os.path.join(tempfile.mkdtemp(), "h.sqlite")
        st = ChatStore(History(path).db); conv = st.new("old", "sonnet"); st.set_session(conv, "gone", "sonnet")
        runner._run([sys.executable, "-c", "import sys; sys.stdin.read(); sys.exit('No conversation found with session ID: gone')"], "hi", conv, "sonnet", lambda: History(path).db)
        self.assertFalse(ChatStore(History(path).db).conv(conv)["session_id"])


class Sending(unittest.TestCase):
    def setUp(self):
        self.gate = Gate(os.path.join(tempfile.mkdtemp(), "scope.json"))
        self.gate.activate("p", "o", "Program O", "u", [("o.com", "web")])

    def later(self, yes):
        def go():
            while not self.gate.d["ai_ask"]:
                time.sleep(0.02)
            self.gate.answer(self.gate.d["ai_ask"][0]["id"], yes)
        threading.Thread(target=go, daemon=True).start()

    def test_waits_for_a_yes(self):
        with self.assertRaisesRegex(ValueError, "Nothing was done yet"):
            consent.check(self.gate, "send_as", {"flow": 1}, wait=0.1)
        x = self.gate.d["ai_ask"][0]
        self.assertIn("Program O", x["text"]); self.assertIn("flow: 1", x["text"])
        self.gate.answer(x["id"], True)
        with self.assertRaises(ValueError):
            consent.check(self.gate, "send_as", {"flow": 2}, wait=0.1)          # another call is another question
        consent.check(self.gate, "send_as", {"flow": 1}, wait=0.1)
        with self.assertRaises(ValueError):
            consent.check(self.gate, "send_as", {"flow": 1}, wait=0.1)          # one yes, one call

    def test_answers_while_it_waits(self):
        self.later(True); consent.check(self.gate, "repeater_send", {"raw": "GET /"}, wait=5)
        self.later(False)
        with self.assertRaisesRegex(ValueError, "said no"):
            consent.check(self.gate, "repeater_send", {"raw": "GET /"}, wait=5)

    def test_a_yes_does_not_follow_to_another_program(self):
        with self.assertRaises(ValueError):
            consent.check(self.gate, "send_as", {"flow": 1}, wait=0.1)
        self.gate.answer(self.gate.d["ai_ask"][0]["id"], True)
        self.gate.activate("p", "q", "Q", "u", [("q.com", "web")])
        with self.assertRaises(ValueError):
            consent.check(self.gate, "send_as", {"flow": 1}, wait=0.1)

    def test_long_calls_and_the_switch(self):
        with self.assertRaisesRegex(ValueError, "too long"):
            consent.check(self.gate, "repeater_send", {"raw": "a" * 3000}, wait=0.1)
        consent.check(self.gate, "history_search", {}, wait=0.1)                # reading is not sending
        with self.assertRaisesRegex(ValueError, "not done|Nothing was done"):
            consent.check(self.gate, "control", {"id": 1}, wait=0.1, what="delete a note")

    def test_every_tool_that_sends_is_covered(self):
        names = {t["name"] for t in mcp_server.TOOLS}
        self.assertLessEqual(consent.SENDS, names)
        says = {t["name"] for t in mcp_server.TOOLS if t["description"].lower().startswith(("send ", "sends ")) or "sent as" in t["description"]}
        self.assertLessEqual(says, consent.SENDS)


if __name__ == "__main__":
    unittest.main()
