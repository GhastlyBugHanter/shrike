"""The radar: quiet reopening, two sources side by side, Bugcrowd's own list, notices, start kit."""
import os, sys, tempfile, time, unittest
import _setup  # noqa: F401
from shrike.radar import brief, kit, service
from shrike.radar.core import NEW, REOPENED, SCOPE, Event, run_cycle, run_scopes
from shrike.radar.sources import BugcrowdNew, Program
from shrike.radar.store import Store


def P(pid, open=True, bounty=True, scopes=None): return Program(pid, pid.upper(), "https://x/" + pid, bounty, open, scopes)


class Fake:
    def __init__(self, kind="dump", plat="fake", **k):
        self.kind, self.platform, self.progs, self.details = kind, plat, [], {}
        self.__dict__.update(k)
    def list(self): return [Program(**vars(p)) for p in self.progs]
    def detail(self, p): return self.details.get(p.pid, [])
    def done(self): pass


def kinds(ev): return sorted((e.kind, e.pid) for e in ev)


class Rounds(unittest.TestCase):
    def setUp(self): self.st, self.log = Store(":memory:"), []
    def run_(self, src, **k): return run_cycle(self.st, src, log=self.log.append, reopen_days=7, **k)
    def back(self, pid, col, days): self.st.db.execute("UPDATE programs SET %s=? WHERE pid=?" % col, (time.time() - days * 86400, pid))

    def test_short_absence_is_quiet_long_is_not(self):
        s = Fake(); full = [P("a", scopes=[]), P("b", scopes=[])]
        s.progs = full; self.run_(s); self.back("b", "first_seen", 20)
        for days, want in ((1, []), (8, [(REOPENED, "b")])):
            s.progs = full[:1]; self.run_(s)
            self.assertEqual(self.st.programs("fake")["b"]["open"], 0)
            self.back("b", "closed_at", days)
            s.progs = full; self.assertEqual(kinds(self.run_(s)), want)
            self.assertEqual(self.st.programs("fake")["b"]["open"], 1)

    def test_absence_is_counted_from_the_first_round_it_was_gone(self):
        s = Fake(); s.progs = [P("a", scopes=[])]; self.run_(s)
        s.progs = [P("a", open=False, scopes=[])]; self.run_(s); self.back("a", "closed_at", 8)
        self.run_(s)                                             # still listed as paused
        s.progs = [P("a", scopes=[])]; self.assertEqual(kinds(self.run_(s)), [(REOPENED, "a")])

    def test_newest_page_finds_new_and_closes_nothing(self):
        dump, new = Fake(), Fake("api", partial=True)
        dump.progs = [P(x, scopes=[(x + ".com", "url")]) for x in "abc"]; self.run_(dump)
        new.progs = [P("a")]; self.assertEqual(self.run_(new), [])
        new.progs = [P("n"), P("a")]; new.details = {"n": [("https://n.com", "website")]}
        self.assertEqual(kinds(self.run_(new)), [(NEW, "n")])
        self.assertEqual(sum(r["open"] for r in self.st.programs("fake").values()), 4)
        self.run_(dump)                                          # the public list is behind: n must stay open
        self.assertEqual(self.st.programs("fake")["n"]["open"], 1)
        dump.progs.append(P("n", scopes=[("n.com", "url")]))
        self.assertEqual(self.run_(dump), [])                    # no second alarm, no false new scope
        dump.progs[-1] = P("n", scopes=[("n.com", "url"), ("api.n.com", "api")])
        self.assertEqual(kinds(self.run_(dump)), [(SCOPE, "n")])

    def test_api_beside_dump(self):
        dump, api = Fake(), Fake("api")
        dump.progs = [P("a", scopes=[("a.com", "url")]), P("b", scopes=[("b.com", "url")])]; self.run_(dump)
        api.progs = [P("a"), P("b"), P("private")]; api.details = {"a": [("https://a.com", "url")]}
        self.assertEqual(self.run_(api, refresh=0), [])          # first API round is silent, but says what it knew more
        self.assertTrue(any("PRIVATE" in m for m in self.log))
        dump.progs[1] = P("b", scopes=[("b.com", "url"), ("new.b.com", "url")])
        self.assertEqual(kinds(run_scopes(self.st, dump, log=self.log.append)), [(SCOPE, "b")])   # not 2.5 hours later
        self.assertEqual(self.st.programs("fake")["private"]["open"], 1)
        self.assertEqual(self.run_(api, refresh=9), [])          # other spelling of a.com: saved without an alarm
        api.details["a"].append(("new.a.com", "url"))
        self.assertEqual(kinds(self.run_(api, refresh=9)), [(SCOPE, "a")])
        dump.progs.append(P("ghost", scopes=[]))
        self.assertEqual(run_scopes(self.st, dump), []); self.assertNotIn("ghost", self.st.programs("fake"))

    def test_old_database_is_upgraded(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "r.sqlite"); db = sqlite3.connect(f)
            db.executescript("CREATE TABLE programs(platform TEXT,pid TEXT,name TEXT,url TEXT,bounty INT,open INT,fingerprint TEXT,"
                             "scopes_checked REAL,first_seen REAL,last_seen REAL,PRIMARY KEY(platform,pid));"
                             "INSERT INTO programs VALUES('yeswehack','y','Y','u',1,1,'1',5,1,1),('hackerone','h','H','u',1,1,'1',5,1,1);")
            db.commit(); db.close()
            for _ in range(2):
                s = Store(f)
                self.assertEqual((s.programs("yeswehack")["y"]["api_checked"], s.programs("hackerone")["h"]["api_checked"]), (5, None)); s.close()


class BugcrowdList(unittest.TestCase):
    def item(self, slug, pay="$3,000", **k):
        return dict({"name": slug, "briefUrl": "/engagements/" + slug, "accessStatus": "open", "isDemo": False, "rewardSummary": {"maxReward": pay}}, **k)
    def src(self, items):
        class H:
            def get(s, url, **k): return {"engagements": items}, None
        return BugcrowdNew(H())
    def test_parse(self):
        got = self.src([self.item("a"), self.item("pts", "Points"), self.item("shut", accessStatus="closed"), self.item("demo", isDemo=True)]).list()
        self.assertEqual([(p.pid, p.bounty, p.open) for p in got], [("https://bugcrowd.com/engagements/a", True, True),
                         ("https://bugcrowd.com/engagements/pts", False, True), ("https://bugcrowd.com/engagements/shut", True, False)])
    def test_new_shape_is_an_error_not_an_empty_list(self):
        with self.assertRaises(ValueError): self.src([]).list()


class Service(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); d = self.tmp.name
        self.old = {k: getattr(service, k) for k in ("notify", "log", "QUEUE", "SHARED", "sources")}; self.kf, self.bf = kit.FOLDER, brief.FOLDER
        self.sent, self.lines, self.down = [], [], False
        def notify(cfg, title, msg, click=None, urgent=False, priority=None):
            if self.down: raise OSError("no net")
            self.sent.append((title, msg, 5 if urgent else (priority or 3)))
        service.notify, service.log, service.QUEUE, service.SHARED = notify, self.lines.append, os.path.join(d, "q.json"), d
        kit.FOLDER, brief.FOLDER = os.path.join(d, "kits"), os.path.join(d, "briefs")
        self.cfg, self.st = service.load_config(), Store(":memory:"); self.cfg["radar"]["only_bounty"] = "yes"
    def tearDown(self):
        for k, v in self.old.items(): setattr(service, k, v)
        kit.FOLDER, brief.FOLDER = self.kf, self.bf; self.tmp.cleanup()

    def test_only_new_paying_is_loud_even_in_a_crowd(self):
        self.st.upsert_program("fake", P("n")); self.st.add_scopes("fake", "n", [("https://n.com", "url"), ("api.n.com", "api")])
        ev = [Event(REOPENED, "fake", "r%d" % i, "R", "", True) for i in range(6)] + [Event(NEW, "fake", "n", "N", "https://n", True)]
        service.announce(self.cfg, self.st, ev)
        self.assertEqual([p for _, _, p in self.sent], [5, 2]); self.assertEqual(self.sent[0][0], NEW + ": N")
        self.assertIn("1 web", self.sent[0][1]); self.assertIn("1 api", self.sent[0][1])
        kits = os.listdir(kit.FOLDER); self.assertEqual(len(kits), 1)
        text = open(os.path.join(kit.FOLDER, kits[0]), encoding="utf-8").read()
        self.assertIn("api.n.com", text); self.assertIn("\n5. ", text)

    def test_failed_notice_comes_back_once(self):
        self.down = True; service.send(self.cfg, "T", "m", urgent=True); service.flush(self.cfg); self.assertEqual(self.sent, [])
        self.down = False; service.flush(self.cfg); service.flush(self.cfg)
        self.assertEqual([(t, p) for t, _, p in self.sent], [("T", 5)])

    def test_order_and_fallback(self):
        self.cfg["hackerone"].update(username="u", token="t"); real = self.old["sources"](self.cfg, None, self.st)
        self.assertEqual(([p for p, _, _ in real][0], [p for p, _, _ in real][-1]), ("bugcrowd", "hackerone"))
        class Broken(Fake):
            def list(self): raise OSError("401")
        dump = Fake(plat="hackerone"); dump.progs = [P("a", scopes=[])]
        service.sources = lambda *a: [("hackerone", Broken("api", "hackerone"), dump)]
        service.cycle(self.cfg, self.st, None)
        dump.progs = [P("a", scopes=[]), P("n", scopes=[("n.com", "url")])]
        self.assertEqual(kinds(service.cycle(self.cfg, self.st, None)), [(NEW, "n")])
        self.assertIn('"source": "dump"', self.st.meta("status:hackerone"))


if __name__ == "__main__":
    unittest.main()
