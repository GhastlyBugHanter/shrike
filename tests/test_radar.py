import json, os, sys, tempfile, unittest
import _setup  # noqa: F401
from shrike.radar.core import BOUNTY, NEW, REOPENED, SCOPE, export_scope, run_cycle
from shrike.radar.sources import DumpSource, HackerOneApi, IntigritiApi, Program, YesWeHackApi
from shrike.radar.store import Store


class Fake:
    platform, kind = "fake", "api"
    def __init__(self): self.progs, self.details, self.calls = [], {}, []
    def list(self): return [Program(**vars(p)) for p in self.progs] if self.progs is not None else None
    def detail(self, p): self.calls.append(p.pid); return self.details.get(p.pid, [])
    def done(self): pass


def P(pid, open=True, bounty=True, scopes=None, fp=None):
    return Program(pid, pid.upper(), "https://x/" + pid, bounty, open, scopes, fp)


class RadarTest(unittest.TestCase):
    def setUp(self):
        self.store, self.src = Store(":memory:"), Fake()
        self.run = lambda **k: run_cycle(self.store, self.src, log=lambda m: None, **k)

    def kinds(self, ev): return sorted((e.kind, e.pid) for e in ev)

    def test_inline_scopes_lifecycle(self):
        s = self.src
        s.progs = [P("a", scopes=[("a.com", "url")]), P("b", scopes=[("b.com", "url")])]
        self.assertEqual(self.run(), [])                       # baseline is silent
        self.assertEqual(self.run(), [])                       # nothing changed
        s.progs = [P("a", scopes=[("a.com", "url"), ("api.a.com", "api")]), P("c", scopes=[("c.com", "url")])]
        ev = self.run()
        self.assertEqual(self.kinds(ev), [(NEW, "c"), (SCOPE, "a")])
        self.assertIn("api.a.com", [e for e in ev if e.kind == SCOPE][0].detail)
        s.progs.append(P("b", scopes=[("b.com", "url")]))      # b vanished last round, is back
        self.assertEqual(self.kinds(self.run()), [(REOPENED, "b")])
        self.assertEqual(self.run(), [])

    def test_closed_then_open_and_bounty_added(self):
        s = self.src
        s.progs = [P("a", open=False, scopes=[]), P("v", bounty=False, scopes=[])]
        self.run()
        s.progs = [P("a", scopes=[]), P("v", bounty=True, scopes=[])]
        self.assertEqual(self.kinds(self.run()), [(BOUNTY, "v"), (REOPENED, "a")])

    def test_truncated_list_closes_nothing(self):
        s = self.src
        s.progs = [P("p%d" % i, scopes=[]) for i in range(20)]
        self.run()
        s.progs = s.progs[:3]
        self.run()
        s.progs = [P("p%d" % i, scopes=[]) for i in range(20)]
        self.assertEqual(self.run(), [])                       # no false REOPENED

    def test_unchanged_list_is_skipped(self):
        self.src.progs = None
        self.assertEqual(self.run(), [])

    def test_detail_source_fingerprint(self):
        s = self.src
        s.progs = [P("a", fp="1"), P("b", fp="1")]
        s.details = {"a": [("a.com", "url")], "b": [("b.com", "url")]}
        self.assertEqual(self.run(), [])
        self.assertEqual(sorted(s.calls), ["a", "b"])
        s.calls.clear(); self.run()
        self.assertEqual(s.calls, [])                          # same fingerprint -> no requests
        s.progs = [P("a", fp="2"), P("b", fp="1"), P("n", fp="1")]
        s.details["a"] = [("a.com", "url"), ("new.a.com", "url")]
        s.details["n"] = [("n.com", "url")]
        self.assertEqual(self.kinds(self.run()), [(NEW, "n"), (SCOPE, "a")])
        self.assertEqual(sorted(s.calls), ["a", "n"])

    def test_detail_source_rotation_and_slow_baseline(self):
        s = self.src
        s.progs = [P("p%d" % i) for i in range(10)]
        s.details = {"p%d" % i: [("h%d" % i, "url")] for i in range(10)}
        self.run(refresh=4)
        self.assertEqual(len(s.calls), 4)
        self.assertEqual(self.run(refresh=4), [])              # first scope read of a program is silent
        self.run(refresh=4)
        self.assertEqual(len(set(s.calls)), 10)
        s.details["p0"].append(("extra", "url"))
        got = []
        for _ in range(4): got += self.run(refresh=4)
        self.assertEqual(self.kinds(got), [(SCOPE, "p0")])

    def test_detail_error_does_not_stop_cycle(self):
        s = self.src
        s.progs = [P("a", fp="1")]
        s.detail = lambda p: (_ for _ in ()).throw(IOError("boom"))
        self.assertEqual(self.run(), [])

    def test_source_switch_rebaselines(self):
        s = self.src
        s.progs = [P("a", scopes=[("a.com", "url")])]
        self.run()
        s.kind = "dump"; s.progs = [P("a", scopes=[("https://a.com", "url")]), P("z", scopes=[])]
        self.assertEqual(self.run(), [])

    def test_export(self):
        self.src.progs = [P("a/b c", scopes=[("a.com", "url")])]
        self.run()
        with tempfile.TemporaryDirectory() as d:
            doc = json.load(open(export_scope(self.store, "fake", "a/b c", d), encoding="utf-8"))
        self.assertEqual(doc["in_scope"], [{"target": "a.com", "type": "url"}])
        self.assertFalse(doc["rules_read"])


class FakeHttp:
    def __init__(self, pages): self.pages, self.urls = pages, []
    def get(self, url, headers=None, etag=None, pause=None):
        self.urls.append(url)
        for k, v in self.pages.items():
            if k in url: return v, "etag1"
        raise AssertionError(url)


class ParserTest(unittest.TestCase):
    def test_dumps(self):
        cases = {
            "hackerone": [{"handle": "acme", "name": "Acme", "url": "u", "offers_bounties": True, "submission_state": "open",
                           "targets": {"in_scope": [{"asset_identifier": "a.com", "asset_type": "URL", "eligible_for_submission": True},
                                                    {"asset_identifier": "no.com", "asset_type": "URL", "eligible_for_submission": False}]}}],
            "bugcrowd": [{"name": "B", "url": "https://bugcrowd.com/engagements/b", "max_payout": 5000,
                          "targets": {"in_scope": [{"type": "website", "target": "a.com", "uri": "", "name": "a.com"}]}}],
            "intigriti": [{"id": "uuid", "name": "I", "url": "u", "status": "open", "max_bounty": {"value": 30000, "currency": "USD"},
                           "targets": {"in_scope": [{"type": "url", "endpoint": "a.com", "description": None, "impact": "Tier 2"}]}}],
            "yeswehack": [{"id": "slug", "name": "Y", "disabled": False, "max_bounty": 3000,
                           "targets": {"in_scope": [{"target": "a.com", "type": "web-application"}]}}],
        }
        for plat, data in cases.items():
            p = DumpSource(plat, FakeHttp({"_data.json": data})).list()[0]
            self.assertTrue(p.pid and p.open and p.bounty, plat)
            self.assertEqual([i for i, _ in p.scopes], ["a.com"], plat)

    def test_yeswehack_api(self):
        item = {"title": "T", "slug": "t", "bounty": True, "disabled": False, "archived": False,
                "scopes_count": 2, "last_update_at": "2026-11-27T17:07:03+01:00"}
        http = FakeHttp({"programs?page=1": {"pagination": {"nb_pages": 2}, "items": [item]},
                         "programs?page=2": {"pagination": {"nb_pages": 2}, "items": [dict(item, slug="u", disabled=True)]},
                         "programs/t": {"scopes": [{"scope": "https://t.com", "scope_type": "web-application"}]}})
        api = YesWeHackApi(http)
        progs = api.list()
        self.assertEqual([(p.pid, p.open) for p in progs], [("t", True), ("u", False)])
        self.assertEqual(api.detail(progs[0]), [("https://t.com", "web-application")])

    def test_hackerone_api(self):
        http = FakeHttp({"structured_scopes": {"data": [{"attributes": {"asset_type": "URL", "asset_identifier": "a.com", "eligible_for_submission": True}}]},
                         "programs?": {"data": [{"attributes": {"handle": "acme", "name": "Acme", "submission_state": "open", "offers_bounties": True}}]}})
        api = HackerOneApi(http, "u", "t")
        p = api.list()[0]
        self.assertEqual((p.pid, p.open, p.bounty), ("acme", True, True))
        self.assertEqual(api.detail(p), [("a.com", "URL")])

    def test_intigriti_api(self):
        http = FakeHttp({"programs/uuid": {"domains": {"content": [{"endpoint": "a.com", "type": {"value": "Url"}, "tier": {"value": "Tier 1"}},
                                                                    {"endpoint": "x.com", "type": {"value": "Url"}, "tier": {"value": "Out Of Scope"}}]}},
                         "programs?": {"maxCount": 1, "records": [{"id": "uuid", "name": "I", "status": {"value": "Open"}, "maxBounty": {"value": 100}}]}})
        api = IntigritiApi(http, "t")
        p = api.list()[0]
        self.assertTrue(p.open and p.bounty)
        self.assertEqual(api.detail(p), [("a.com", "Url")])


if __name__ == "__main__":
    unittest.main()
