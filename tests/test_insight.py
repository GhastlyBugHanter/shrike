import os, sys, unittest
import _setup  # noqa: F401
from shrike.insight import passive, recon, sitemap
from shrike.proxy.history import History
from shrike.scope.gate import Gate


def save(h, uid, method, path, status=200, ctype="application/json", body=b"{}", req_headers=(), resp_headers=(), req_body=b"", host="app.x.com", scheme="https"):
    h.save(uid, "proxy", method, scheme, host, 443, path, "HTTP/2.0", list(req_headers), req_body, status=status,
           resp_headers=[("Content-Type", ctype)] + list(resp_headers), resp_body=body)
    return h.id_of(uid)


class MapTest(unittest.TestCase):
    def test_shape(self):
        self.assertEqual(sitemap.shape("/v2/files/12?b=1&a=2&a=3"), ("/v2/files/{id}", ["a", "b"]))
        self.assertEqual(sitemap.shape("/u/3f2a9c1e-1b2c-4d5e-8f90-123456789abc/x")[0], "/u/{id}/x")
        self.assertEqual(sitemap.shape("/static/main.8c1f.js")[0], "/static/main.8c1f.js")
        self.assertEqual(sitemap.shape("/")[0], "/")

    def test_endpoints(self):
        h = History(":memory:")
        save(h, "1", "GET", "/v2/files/12?x=1"); save(h, "2", "GET", "/v2/files/13?y=1", status=403)
        save(h, "3", "PUT", "/v2/files/13", req_body=b'{"name":"n","tags":[1]}')
        save(h, "4", "POST", "/login", req_body=b"user=a&pass=b", ctype="text/html")
        save(h, "5", "GET", "/", host="other.org")
        self.assertEqual([x["host"] for x in sitemap.hosts(h)], ["app.x.com", "other.org"])
        e = {x["path"]: x for x in sitemap.endpoints(h, "app.x.com")}
        self.assertEqual(sorted(e), ["/login", "/v2/files/{id}"])
        f = e["/v2/files/{id}"]
        self.assertEqual((f["methods"], f["statuses"], f["params"], f["body_keys"], f["count"], f["last"]),
                         (["GET", "PUT"], [200, 403], ["x", "y"], ["name", "tags"], 3, 3))
        self.assertEqual(e["/login"]["body_keys"], ["pass", "user"])


class PassiveTest(unittest.TestCase):
    def rules(self, **kw):
        h = History(":memory:")
        return {r[0]: r for r in passive.check(h.get(save(h, "u", "GET", kw.pop("path", "/page"), **kw)))}

    def test_headers_and_cookies(self):
        r = self.rules(ctype="text/html", body=b"<html>hi</html>", resp_headers=[("Set-Cookie", "sid=1; Path=/"), ("Set-Cookie", "ok=1; Secure; HttpOnly; SameSite=Lax"), ("Server", "nginx/1.18.0")])
        for want in ("No Content-Security-Policy", "Can be framed", "No HSTS", "No nosniff", "Cookie without protection flags", "Version number in a header"):
            self.assertIn(want, r)
        self.assertEqual(r["Cookie without protection flags"][2], "cookie sid")
        good = self.rules(ctype="text/html", body=b"<html>hi</html>", resp_headers=[("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                          ("Strict-Transport-Security", "max-age=1"), ("X-Content-Type-Options", "nosniff"), ("Server", "nginx")])
        self.assertEqual(good, {})
        self.assertEqual(self.rules(), {})                                     # a plain JSON answer gives nothing

    def test_a_key_beside_a_listener_is_not_shown(self):
        r = self.rules(path="/a.js", ctype="application/javascript", body=b'window.addEventListener("message",function(e){go(e.data)});k="AKIAIOSFODNN7EXAMPLE"')
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", str(r)); self.assertIn("Message listener without a visible sender check", r)

    def test_cors_secrets_traces(self):
        r = self.rules(req_headers=[("Origin", "https://evil.example")], resp_headers=[("Access-Control-Allow-Origin", "https://evil.example"), ("Access-Control-Allow-Credentials", "true")])
        self.assertEqual(r["CORS reflects the sender"][1], "medium")
        self.assertNotIn("CORS reflects the sender", self.rules(req_headers=[("Origin", "https://app.x.com")], resp_headers=[("Access-Control-Allow-Origin", "https://app.x.com"), ("Access-Control-Allow-Credentials", "true")]))
        self.assertIn("CORS: star with credentials", self.rules(resp_headers=[("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")]))
        r = self.rules(ctype="application/javascript", body=b'var k="AKIAIOSFODNN7EXAMPLE"; var h="10.20.30.40";', resp_headers=[("X-Content-Type-Options", "nosniff")])
        self.assertIn("AKIAIO", r["Possible secret in the response"][3]); self.assertNotIn("AKIAIOSFODNN7EXAMPLE", r["Possible secret in the response"][3])   # masked
        self.assertEqual(r["Internal address in the response"][3], "10.20.30.40")
        self.assertIn("Error output in the response", self.rules(status=500, body=b'Traceback (most recent call last):\n File "x.py"'))
        self.assertIn("Parameter echoed in the page", self.rules(path="/s?q=zzqqxx77", ctype="text/html", body=b"<p>You searched zzqqxx77</p>"))
        self.assertNotIn("Parameter echoed in the page", self.rules(path="/s?q=123456", ctype="text/html", body=b"<p>123456</p>"))

    def test_scan_is_incremental_and_scoped(self):
        h = History(":memory:"); p = passive.Passive(h)
        save(h, "1", "GET", "/a", ctype="text/html", body=b"<html></html>"); save(h, "2", "GET", "/a", ctype="text/html", body=b"<html></html>")
        save(h, "3", "GET", "/", ctype="text/html", body=b"<html></html>", host="cdn.other.net")
        g = Gate(); g.activate("p", "x", "X", "u", [("app.x.com", "web")])
        r = p.scan(g)
        self.assertEqual((r["read"], r["left"]), (3, 0)); self.assertGreater(r["new"], 0)
        rows = p.list()
        self.assertEqual({x["host"] for x in rows}, {"app.x.com"})             # out of scope is not reported
        self.assertEqual(len(rows), len({(x["rule"], x["place"]) for x in rows}))   # the same thing twice is one row
        self.assertEqual(p.scan(g), {"read": 0, "new": 0, "left": 0})
        save(h, "4", "GET", "/b", ctype="text/html", body=b"<html></html>")
        self.assertEqual(p.scan(g)["read"], 1)
        p.reset(); self.assertEqual(p.list(), []); self.assertEqual(p.scan(g)["read"], 4)


class ReconTest(unittest.TestCase):
    def test_extract(self):
        js = '''fetch("/api/v2/users/"+id); axios.get('/api/v2/export?format=csv&since=1'); var a="/img/logo.png", b="//cdn", c="/x";
                const u = "https://api.x.com/v3/billing"; const o = `https://partner.example.org/hook`; "/a b"; "/api/v2/teams/{teamId}/members"'''
        paths, urls = recon.extract(js)
        self.assertEqual(paths, {"/api/v2/users/", "/api/v2/export?format=csv&since=1", "/api/v2/teams/{teamId}/members"})
        self.assertEqual(urls, {"https://api.x.com/v3/billing", "https://partner.example.org/hook"})

    def test_analyse(self):
        h = History(":memory:")
        save(h, "1", "GET", "/api/v2/users/7")
        src = save(h, "2", "GET", "/static/app.js", ctype="application/javascript",
                   body=b'get("/api/v2/users/55"); get("/api/v2/admin/audit?from=1&limit=5"); x="https://app.x.com/api/v2/secret-area"; y="https://stats.other.net/c";')
        save(h, "3", "GET", "/img.png", ctype="image/png", body=b"\x89PNG\x00")
        g = Gate(); g.activate("p", "x", "X", "u", [("*.x.com", "web"), ("app.x.com", "web")])
        r = recon.analyse(h, "app.x.com", g)
        paths = {p["path"]: p for p in r["paths"]}
        self.assertTrue(paths["/api/v2/users/{id}"]["seen"])                   # already requested, with another id
        self.assertFalse(paths["/api/v2/admin/audit"]["seen"]); self.assertFalse(paths["/api/v2/secret-area"]["seen"])
        self.assertEqual(paths["/api/v2/admin/audit"]["source"], src)
        self.assertEqual({x["host"]: x["in_scope"] for x in r["hosts"]}, {"app.x.com": True, "stats.other.net": False})
        self.assertEqual({x["name"] for x in r["params"]}, {"from", "limit"})
        self.assertEqual(r["read"], 2)


if __name__ == "__main__":
    unittest.main()
