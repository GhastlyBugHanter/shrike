"""Traffic behind an open report must survive everything."""
import os
import sqlite3
import tempfile
import unittest

import _setup  # noqa: F401
from shrike.proxy import locks, scrub
from shrike.proxy.history import History

SECRET = [("Cookie", "sid=abc123")]


class Locks(unittest.TestCase):
    def setUp(self):
        self.h, self.n = History(":memory:"), 0
        for host in ("a.x.com", "x.com", "evilx.com", "y.com"):
            self.put(host)
        self.put("cdn.net", "p:one")
        locks.add(self.h.db, "Report 1", ["*.x.com"], ["p:one"])

    def put(self, host, program="", status=200, h=None):
        self.n += 1
        h = h or self.h
        h.program = lambda: program
        h.save("u%d" % self.n, "proxy", "POST", "https", host, 443, "/", "HTTP/2", SECRET, b"password=x", status=status, resp_headers=SECRET, resp_body=b"r" * 3000, ts=1.0)
        return h.id_of("u%d" % self.n)

    def hosts(self):
        return [r[0] for r in self.h.db.execute("SELECT host FROM flows ORDER BY id")]

    def raw(self):
        return [tuple(r) for r in self.h.db.execute("SELECT host, req_headers, req_body, resp_headers, resp_hash FROM flows WHERE " + locks.LOCKED)]

    def test_nothing_in_clean_up_touches_them(self):
        before = self.raw(); self.assertEqual(len(before), 3)
        self.assertEqual(scrub.preview(self.h.db)["locked"], 3)
        r = scrub.mask(self.h.db, "secrets"); self.assertEqual((r["masked"], r["locked"]), (2, 3)); self.assertEqual(self.raw(), before)
        self.assertEqual(scrub.prune(self.h.db, 1), 2); self.assertEqual(self.raw(), before)
        self.put("y.com"); r = scrub.delete(self.h.db); self.assertEqual((r["deleted"], r["locked"]), (1, 3))
        self.assertEqual(self.hosts(), ["a.x.com", "x.com", "cdn.net"]); self.assertEqual(self.raw(), before)
        self.assertEqual(scrub.share_bodies(self.h.db)["moved"], 0)

    def test_archive_copies_but_leaves_them(self):
        dest = os.path.join(tempfile.mkdtemp(), "h.sqlite"); r = scrub.move_to(self.h.db, dest)
        self.assertEqual((r["moved"], r["kept"]), (5, 3)); self.assertEqual(self.hosts(), ["a.x.com", "x.com", "cdn.net"])

    def test_the_database_itself_says_no(self):
        for sql in ("DELETE FROM flows", "DELETE FROM flows WHERE host='x.com'", "UPDATE flows SET req_headers='[]'", "UPDATE flows SET host='z.com' WHERE host='x.com'"):
            with self.assertRaises(sqlite3.IntegrityError, msg=sql): self.h.db.execute(sql)
            self.h.db.rollback()
        self.h.save_ws("u1", 1, 1, b"m")
        with self.assertRaises(sqlite3.IntegrityError): self.h.db.execute("DELETE FROM ws")
        self.h.db.rollback(); self.assertEqual(len(self.hosts()), 5)

    def test_testing_goes_on(self):
        self.n = 90; self.put("a.x.com", status=None); self.n = 90; self.put("a.x.com")          # the answer arrives later
        self.n = 90; self.put("a.x.com"); i = self.h.id_of("u91"); self.h.save_ws("u91", 1, 1, b"m")
        self.h.set_label(i, "A") if hasattr(self.h, "set_label") else self.h.db.execute("UPDATE flows SET who='A', note='n' WHERE id=?", (i,))
        self.assertEqual(self.h.get(i)["status"], 200)

    def test_saved_requests_stay_on_delete(self):
        self.h.db.execute("UPDATE flows SET note='keep' WHERE host='y.com'"); r = scrub.delete(self.h.db)
        self.assertEqual((r["deleted"], r["saved"], r["locked"]), (1, 1, 3)); self.assertIn("y.com", self.hosts())

    def test_repeater_of_a_locked_host(self):
        from shrike.repeater.store import Repeater
        Repeater(self.h)
        for t in ("https://a.x.com", "https://y.com"):
            self.h.db.execute("INSERT INTO repeater(name,target,raw) VALUES('r',?,'GET / HTTP/1.1\nCookie: s=1')", (t,))
        scrub.mask(self.h.db, "secrets")
        self.assertEqual([("s=1" in r[0]) for r in self.h.db.execute("SELECT raw FROM repeater ORDER BY id")], [True, False])

    def test_both_ways_of_asking_agree(self):
        self.h.db.execute("INSERT INTO flows(uid,host,program) VALUES('n1',NULL,NULL),('n2','A.X.COM',NULL),('n3','ax.com',''),('n4',NULL,'p:one')")
        ids = lambda c: [r[0] for r in self.h.db.execute("SELECT uid FROM flows WHERE %s ORDER BY id" % c)]
        self.assertEqual(ids(locks.LOCKED), ids(locks._ROW)); self.assertEqual(ids(locks.LOCKED), ["u1", "u2", "u5", "n2", "n4"])
        self.assertEqual(len(ids("NOT " + locks.LOCKED)), 4); self.assertEqual(locks.listing(self.h.db)[0]["requests"], 5)

    def test_unlock(self):
        self.assertEqual([(x["name"], x["requests"]) for x in locks.listing(self.h.db)], [("Report 1", 3)])
        with self.assertRaises(ValueError): locks.remove(self.h.db, "nope")
        for bad in (("", ["x.com"]), ("n", []), ("n", ["*"]), ("n", ["com"])):
            with self.assertRaises(ValueError, msg=bad): locks.add(self.h.db, *bad)
        locks.remove(self.h.db, "Report 1"); self.assertEqual(scrub.delete(self.h.db)["deleted"], 5)


if __name__ == "__main__":
    unittest.main()
