import json, os, sys, time, unittest
import _setup  # noqa: F401
from shrike.proxy import scrub
from shrike.proxy.history import History


class ScrubTest(unittest.TestCase):
    def setUp(self):
        self.h = History(":memory:")

    def add(self, uid, body=b"", ts=None, headers=None, host="app.example.com"):
        self.h.save(uid, "proxy", "POST", "https", host, 443, "/x", "HTTP/2.0", headers or [["Cookie", "sid=AAA"]], body,
                    status=200, resp_headers=[["Set-Cookie", "sid=BBB"], ["Content-Type", "application/json"]],
                    resp_body=b'{"access_token":"TOK","name":"Eva"}', ts=ts)
        return self.h.id_of(uid)

    def test_mask_body_shapes(self):
        self.assertEqual(scrub.mask_body(b""), (b"", False))
        new, c = scrub.mask_body(b'{"a":{"api_key":"K","list":[{"otp":123456}]},"keep":true}')
        self.assertTrue(c)
        self.assertEqual(json.loads(new), {"a": {"api_key": scrub.MASK, "list": [{"otp": scrub.MASK}]}, "keep": True})
        self.assertEqual(scrub.mask_body(b"a=1&token=T&b=2")[0], b"a=1&token=%5Bmasked%5D&b=2")
        for untouched in (b"\xff\xfe binary", b"plain text with password=1 inside a sentence\nsecond line", b'{"name":"Eva"}'):
            self.assertEqual(scrub.mask_body(untouched), (untouched, False))
        self.assertEqual(scrub.mask_body(new)[1], False)                 # already masked: nothing more to do

    def test_save_pattern_is_narrow(self):
        for name in ("password", "user_password", "pwd", "card_number", "cardNumber", "pan", "cc_number", "cvc", "cvv", "security_code"):
            self.assertTrue(scrub.SAVE_FIELD.search(name), name)
        for name in ("token", "csrf_token", "session", "api_key", "code", "card", "company", "refresh_token"):
            self.assertFalse(scrub.SAVE_FIELD.search(name), name)

    def test_mask_secrets_and_logins(self):
        from shrike.proxy import history
        history.MASK_LOGINS = False
        try:
            a = self.add("a", b'{"password":"hunter2"}'); b = self.add("b", b'{"q":"shoes"}')
        finally:
            history.MASK_LOGINS = True
        p = scrub.preview(self.h.db)
        self.assertEqual((p["flows"], p["logins"], p["with_secrets"]), (2, 1, 2))
        self.assertEqual(scrub.mask(self.h.db, "logins")["masked"], 1)
        self.assertNotIn("hunter2", self.h.get(a)["req_body"]["text"])
        self.assertIn(["Cookie", "sid=AAA"], [list(x) for x in self.h.get(b)["req_headers"]])   # not a login: untouched
        self.assertEqual(scrub.mask(self.h.db, "secrets")["masked"], 1)
        d = self.h.get(b)
        self.assertIn(["Cookie", scrub.MASK], [list(x) for x in d["req_headers"]])
        self.assertIn(["Set-Cookie", scrub.MASK], [list(x) for x in d["resp_headers"]])
        self.assertNotIn("TOK", d["resp_body"]["text"]); self.assertIn("Eva", d["resp_body"]["text"])
        self.assertEqual(scrub.preview(self.h.db)["with_secrets"], 0)

    def test_delete_by_host_and_age(self):
        now = time.time()
        self.add("old", ts=now - 5 * 3600); self.add("new", ts=now); self.add("other", ts=now, host="b.example.org")
        self.assertEqual(scrub.delete(self.h.db, host="b.example.org")["deleted"], 1)
        self.assertEqual(scrub.delete(self.h.db, older_hours=2)["deleted"], 1)
        self.assertEqual(self.h.count(), 1)

    def test_prune_keeps_recent_and_workspace_items(self):
        now = time.time()
        old = self.add("old", ts=now - 40 * 86400); kept = self.add("kept", ts=now - 40 * 86400); new = self.add("new", ts=now)
        self.h.save_ws("old", True, True, b"hi", now - 40 * 86400)
        self.h.save_outside("GET", "https", "cdn.net", "/", 200, now - 40 * 86400)
        self.h.save_outside("GET", "https", "cdn.net", "/", 200, now)
        self.h.db.execute("CREATE TABLE ws_items(id INTEGER PRIMARY KEY, flow_id INTEGER)")
        self.h.db.execute("INSERT INTO ws_items(flow_id) VALUES(?)", (kept,))
        self.assertEqual(scrub.prune(self.h.db, 0), 0)                   # 0 = keep everything
        self.assertEqual(self.h.count(), 3)
        self.assertEqual(scrub.prune(self.h.db, 30), 1)
        self.assertEqual(sorted(r["id"] for r in self.h.list({})), sorted([kept, new]))
        self.assertEqual(self.h.db.execute("SELECT COUNT(*) FROM ws").fetchone()[0], 0)
        self.assertEqual(len(self.h.list_outside()), 1)
        self.assertEqual(scrub.prune(self.h.db, 30), 0)


if __name__ == "__main__":
    unittest.main()
