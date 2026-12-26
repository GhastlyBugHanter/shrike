"""The one-click filters in the Proxy history."""
import unittest
import _setup  # noqa: F401
from shrike.proxy.history import History


class Filters(unittest.TestCase):
    def setUp(self):
        self.h = History(":memory:")
        for n, (method, status) in enumerate((("GET", 200), ("HEAD", 200), ("OPTIONS", 204), ("GET", 302), ("GET", 404), ("POST", 201), ("PATCH", 500), ("DELETE", 403))):
            self.h.save("u%d" % n, "proxy", method, "https", "a.example", 443, "/%d" % n, "HTTP/1.1", [], b"", status=status, resp_headers=[], resp_body=b"")
        self.h.save("down", "proxy", "GET", "https", "a.example", 443, "/down", "HTTP/1.1", [], b"", error="refused")

    def tearDown(self): self.h.close()

    def paths(self, **q): return [r["path"] for r in self.h.list(q)]

    def test_changes_data(self): self.assertEqual(self.paths(method="@write"), ["/7", "/6", "/5"])
    def test_errors(self): self.assertEqual(self.paths(status="errors"), ["/7", "/6", "/4"])
    def test_together(self): self.assertEqual(self.paths(method="@write", status="errors"), ["/7", "/6"])
    def test_plain_ones_still_work(self): self.assertEqual((self.paths(method="post"), self.paths(status="3"), self.paths(status="404")), (["/5"], ["/3"], ["/4"]))


if __name__ == "__main__":
    unittest.main()
