import os, sys, tempfile, unittest
import _setup  # noqa: F401
from shrike.proxy.history import History
from shrike.scope.gate import Gate
from shrike.workspace import export
from shrike.workspace.store import GENERAL, Workspace, program_key


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.h = History(":memory:"); self.ws = Workspace(self.h)
        self.h.save("u1", "proxy", "GET", "https", "api.x.com", 443, "/v2/files/12", "HTTP/2.0",
                    [("cookie", "session=SECRET-A"), ("x-xsrf-token", "TOK"), ("accept", "*/*")], b"",
                    status=200, resp_headers=[("Content-Type", "application/json"), ("Set-Cookie", "s=NEW-SECRET")], resp_body=b'{"name":"PRIV-A-FIL"}', duration=0.12)
        self.h.save("u2", "repeater", "POST", "http", "api.x.com", 8080, "/v2/x", "HTTP/1.1", [("Authorization", "Bearer ZZZ")], b'{"a":1}', error="Timeout")
        self.key = program_key({"platform": "bugcrowd", "pid": "ld"})
        self.ws.touch(self.key, "LaunchDemo")

    def test_keys_and_pages(self):
        self.assertEqual(self.key, "bugcrowd:ld"); self.assertEqual(program_key(None), GENERAL)
        self.ws.touch(self.key, "LaunchDemo renamed")
        self.assertEqual(self.ws.page(self.key)["name"], "LaunchDemo renamed")
        self.assertEqual(self.ws.page("nope")["items"]["lead"], [])

    def test_items(self):
        a = self.ws.save_item(self.key, "lead", " Mappnamn renderas rått? ", flow_id=1)
        b = self.ws.save_item(self.key, "cleanup", "Testmapp id 20")
        self.ws.save_item(self.key, "avoid", "Länkförhandsvisningen, blind SSRF")
        self.ws.save_item(self.key, "saved", "", flow_id=1)
        self.ws.save_item(self.key, "lead", "ändrad text", a, "candidate")
        self.ws.save_item(self.key, "cleanup", "Testmapp id 20", b, "done")
        self.ws.save_item(self.key, "cleanup", "x", b, "bogus")                 # unknown state is ignored
        p = self.ws.page(self.key)["items"]
        self.assertEqual((p["lead"][0]["text"], p["lead"][0]["state"], p["lead"][0]["path"]), ("ändrad text", "candidate", "/v2/files/12"))
        self.assertEqual(p["cleanup"][0]["state"], "done")
        self.assertEqual(p["saved"][0]["status"], 200)
        for bad in (("nope", "x", 0), ("lead", "  ", 0), ("lead", "x", 9999)):
            with self.assertRaises(ValueError): self.ws.save_item(self.key, bad[0], bad[1], bad[2])
        other = program_key({"platform": "h1", "pid": "z"}); self.ws.touch(other, "Z")
        with self.assertRaises(ValueError): self.ws.save_item(other, "lead", "x", a)   # another program's row
        self.ws.delete_item(other, a); self.assertEqual(len(self.ws.page(self.key)["items"]["lead"]), 1)
        self.ws.delete_item(self.key, a); self.assertEqual(self.ws.page(self.key)["items"]["lead"], [])
        self.assertIn(self.key, [p["program"] for p in self.ws.programs()])

    def test_handover(self):
        self.ws.set_rules(self.key, "Ingen automatisk skanning.\nBara egna konton.")
        self.ws.save_item(self.key, "lead", "Öppet spår ett", flow_id=1)
        self.ws.save_item(self.key, "lead", "Stängt spår", state="closed")
        self.ws.save_item(self.key, "cleanup", "Testmapp id 20")
        self.ws.save_item(self.key, "saved", "bra kontroll", flow_id=1)
        g = Gate(); g.activate("bugcrowd", "ld", "LaunchDemo", "https://x/p", [("https://x.com/docs", "website"), ("SDKs", "other")])
        g.update({"marker": "bb-me", "exclude": ["blog.x.com"]})
        t = export.handover_text(self.ws.page(self.key), g.view(), ["Konto A", "Konto B"], 2)
        for want in ("HANDOVER: LaunchDemo", "only under /docs", "Not used", "blog.x.com  [never touch", "bb-me", "Konto A, Konto B",
                     "Ingen automatisk skanning.", "- Öppet spår ett  (request 1)", "CLOSED LEADS", "- Stängt spår", "[ ] Testmapp id 20",
                     "1: GET api.x.com/v2/files/12 -> 200  | bra kontroll", "Rules confirmed in Shrike: no"):
            self.assertIn(want, t)
        self.assertNotIn("SECRET", t); self.assertNotIn("TOK", t)

    def test_evidence_masks_session_values(self):
        flows = [self.h.get(1), self.h.get(2)]
        t = export.evidence_text("IDOR på filer", "LaunchDemo", flows)
        for secret in ("SECRET-A", "TOK", "NEW-SECRET", "ZZZ"):
            self.assertNotIn(secret, t)
        for want in ("EVIDENCE: IDOR på filer", "GET https://api.x.com/v2/files/12", "cookie: session=[masked-", "accept: */*",
                     '{"name":"PRIV-A-FIL"}', "--- RESPONSE 200 after 120 ms ---", "POST http://api.x.com:8080/v2/x", '{"a":1}', "--- NO RESPONSE: Timeout ---"):
            self.assertIn(want, t)
        self.assertIn("SECRET-A", export.evidence_text("x", "p", flows, redact=False))

    def test_files_are_written(self):
        with tempfile.TemporaryDirectory() as d:
            old = export.DATA; export.DATA = d
            try:
                path, text = export.write_evidence("Åäö / test: 1", "P", [self.h.get(1)])
                g = Gate()
                hp, _ = export.write_handover(self.ws.page(self.key), g.view(), [], 0)
            finally: export.DATA = old
            self.assertTrue(os.path.basename(path).startswith("evidence-test-1-")); self.assertTrue(os.path.dirname(path).endswith("evidence"))
            self.assertEqual(open(path, encoding="utf-8").read().replace("\r\n", "\n"), text)
            self.assertTrue(os.path.basename(hp).startswith("handover-LaunchDemo-"))


if __name__ == "__main__":
    unittest.main()
