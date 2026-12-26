"""SQLite memory of every program and scope row the radar has seen."""
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS programs(
  platform TEXT, pid TEXT, name TEXT, url TEXT, bounty INT, open INT,
  fingerprint TEXT, scopes_checked REAL, first_seen REAL, last_seen REAL, closed_at REAL, api_checked REAL,
  PRIMARY KEY(platform, pid));
CREATE TABLE IF NOT EXISTS scopes(
  platform TEXT, pid TEXT, ident TEXT, type TEXT, first_seen REAL,
  PRIMARY KEY(platform, pid, ident));
CREATE TABLE IF NOT EXISTS events(ts REAL, kind TEXT, platform TEXT, pid TEXT, text TEXT);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
"""


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=20)
        self.db.row_factory = sqlite3.Row
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        try:
            self.db.execute("ALTER TABLE events ADD COLUMN detail TEXT")
        except sqlite3.OperationalError:
            pass  # column already there
        for col in ("closed_at", "api_checked"):
            try:
                self.db.execute("ALTER TABLE programs ADD COLUMN %s REAL" % col)
            except sqlite3.OperationalError:
                continue
            if col == "api_checked":        # YesWeHack has been read through its API from the start
                self.db.execute("UPDATE programs SET api_checked=scopes_checked WHERE platform='yeswehack'")
        self.db.commit()

    def meta(self, key):
        r = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return r["value"] if r else None

    def set_meta(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, value))

    def programs(self, platform):
        return {r["pid"]: r for r in
                self.db.execute("SELECT * FROM programs WHERE platform=?", (platform,))}

    def upsert_program(self, platform, p):
        now = time.time()
        self.db.execute(
            "INSERT INTO programs(platform,pid,name,url,bounty,open,first_seen,last_seen) "
            "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(platform,pid) DO UPDATE SET "
            "closed_at=CASE WHEN excluded.open=1 THEN NULL WHEN open=1 THEN excluded.last_seen ELSE closed_at END,"
            "name=excluded.name,url=excluded.url,bounty=excluded.bounty,open=excluded.open,"
            "last_seen=excluded.last_seen",
            (platform, p.pid, p.name, p.url, int(p.bounty), int(p.open), now, now))

    def mark_closed(self, platform, pid):
        self.db.execute("UPDATE programs SET open=0, closed_at=? WHERE platform=? AND pid=? AND open=1",
                        (time.time(), platform, pid))

    def scope_idents(self, platform, pid):
        return {r["ident"] for r in self.db.execute(
            "SELECT ident FROM scopes WHERE platform=? AND pid=?", (platform, pid))}

    def scope_rows(self, platform, pid):
        return [(r["ident"], r["type"]) for r in self.db.execute(
            "SELECT ident,type FROM scopes WHERE platform=? AND pid=? ORDER BY ident", (platform, pid))]

    def add_scopes(self, platform, pid, rows):
        now = time.time()
        self.db.executemany("INSERT OR IGNORE INTO scopes VALUES(?,?,?,?,?)",
                            [(platform, pid, i, t, now) for i, t in rows])

    def scopes_done(self, platform, pid, fingerprint):
        self.db.execute("UPDATE programs SET scopes_checked=?, fingerprint=? WHERE platform=? AND pid=?",
                        (time.time(), fingerprint, platform, pid))

    def api_done(self, platform, pid):
        self.db.execute("UPDATE programs SET api_checked=? WHERE platform=? AND pid=?", (time.time(), platform, pid))

    def add_event(self, kind, platform, pid, text, detail=""):
        self.db.execute("INSERT INTO events(ts,kind,platform,pid,text,detail) VALUES(?,?,?,?,?,?)",
                        (time.time(), kind, platform, pid, text, detail))

    def close(self):
        self.db.close()

    def commit(self):
        self.db.commit()
