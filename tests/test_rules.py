import os, sys, tempfile, unittest
import _setup  # noqa: F401
from shrike.proxy.rules import Rules

try:
    import mitmproxy  # noqa: F401
    HAVE_MITM = True
except ImportError:
    HAVE_MITM = False


class Msg:
    def __init__(self, body=b"", path="/a"):
        self.content, self.path, self.headers = body, path, {}
    raw_content = property(lambda self: self.content)


class RulesTest(unittest.TestCase):
    def test_validation(self):
        r = Rules()
        for bad in ({"where": "nowhere", "match": "a"}, {"where": "req-body", "match": ""},
                    {"where": "req-body", "match": "(", "regex": True}, {"where": "req-header", "match": "", "replace": "novalue"},
                    {"where": "req-header", "match": "a", "replace": "X: 1\nY: 2"}):
            with self.assertRaises(ValueError, msg=bad): r.save(bad)
        with self.assertRaises(KeyError): r.save({"id": 9, "where": "req-body", "match": "a"})
        v = r.save({"where": "req-header", "match": "", "replace": "X-Test: 1", "host": " APP.example.com "})
        self.assertEqual((v[0]["id"], v[0]["on"], v[0]["host"], v[0]["hits"]), (1, True, "app.example.com", 0))

    def test_saved_to_disk_toggle_delete(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "rules.json")
            r = Rules(p)
            r.save({"where": "req-body", "match": "a", "replace": "b"}); r.save({"where": "resp-body", "match": "c", "replace": "d"})
            self.assertFalse(r.toggle(1, False)[0]["on"])
            again = Rules(p)
            self.assertEqual([(x["id"], x["on"]) for x in again.view()], [(1, False), (2, True)])
            self.assertEqual([x["id"] for x in again.delete(1)], [2])
            self.assertEqual(again.save({"where": "req-body", "match": "x"})[-1]["id"], 3)
            self.assertEqual(Rules(os.path.join(d, "missing.json")).view(), [])
            with open(p, "w") as f: f.write("{broken")
            self.assertEqual(Rules(p).view(), [])                       # a damaged file never stops the proxy

    def test_body_and_path(self):
        r = Rules()
        r.save({"where": "req-body", "match": '"role":"user"', "replace": '"role":"admin"'})
        r.save({"where": "req-body", "match": r"id=(\d+)", "replace": r"id=\g<1>0", "regex": True})
        r.save({"where": "req-path", "match": "/v1/", "replace": "/v2/"})
        r.save({"where": "req-path", "match": "^/", "replace": "http://evil/", "regex": True})    # must stay a path
        r.save({"where": "resp-body", "match": "false", "replace": "true", "host": "other.example.org"})
        r.save({"where": "req-body", "match": "a.c", "replace": "$1"})                               # literal: no regex meaning
        m = Msg(b'{"role":"user"} id=7 a.c abc', "/v1/users")
        self.assertEqual(r.apply(m, "req", "app.example.com", m), [1, 2, 3, 6])
        self.assertEqual((m.content, m.path), (b'{"role":"admin"} id=70 $1 abc', "/v2/users"))
        resp = Msg(b'{"paid":false}')
        self.assertEqual(r.apply(resp, "resp", "app.example.com"), [])    # host filter
        self.assertEqual(r.apply(resp, "resp", "x.other.example.org"), [5])
        self.assertEqual(resp.content, b'{"paid":true}')
        self.assertEqual({x["id"]: x["hits"] for x in r.view()}, {1: 1, 2: 1, 3: 1, 4: 0, 5: 1, 6: 1})
        r.toggle(1, False)
        m = Msg(b'{"role":"user"}'); self.assertEqual(r.apply(m, "req", "app.example.com", m), [])
        b = Msg(b"\xff\xfe\x00user"); self.assertEqual(r.apply(b, "req", "app.example.com", b), [])   # binary left alone

    @unittest.skipUnless(HAVE_MITM, "needs mitmproxy (run on the PC with python\\python.exe)")
    def test_headers(self):
        from mitmproxy import http
        r = Rules()
        r.save({"where": "req-header", "match": "", "replace": "X-Forwarded-For: 127.0.0.1"})
        r.save({"where": "req-header", "match": r"^Referer:.*$", "replace": "", "regex": True})
        r.save({"where": "req-header", "match": "Bearer AAA", "replace": "Bearer BBB"})
        q = http.Request.make("GET", "https://app.example.com/a", b"", {"Referer": "https://x/", "Authorization": "Bearer AAA"})
        self.assertEqual(r.apply(q, "req", "app.example.com", q), [1, 2, 3])
        self.assertEqual(q.headers.get("X-Forwarded-For"), "127.0.0.1")
        self.assertNotIn("Referer", q.headers)
        self.assertEqual(q.headers["Authorization"], "Bearer BBB")


if __name__ == "__main__":
    unittest.main()
