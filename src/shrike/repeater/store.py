"""Saved repeater requests and which sends belong to each."""
import difflib
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS repeater(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, target TEXT, raw TEXT, created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS repeater_sends(item_id INT, flow_id INT, ts REAL);
CREATE INDEX IF NOT EXISTS repeater_sends_item ON repeater_sends(item_id);
"""


class Repeater:
    def __init__(self, history):
        self.h, self.db = history, history.db
        self.db.executescript(SCHEMA)
        if "base_flow" not in {r[1] for r in self.db.execute("PRAGMA table_info(repeater)")}:
            self.db.execute("ALTER TABLE repeater ADD COLUMN base_flow INT")     # the recorded request it came from
            self.db.commit()

    def items(self):
        return [dict(r) for r in self.db.execute(
            "SELECT r.id, r.name, r.target, r.updated, (SELECT COUNT(*) FROM repeater_sends s WHERE s.item_id=r.id) sends "
            "FROM repeater r ORDER BY r.updated DESC")]

    def get(self, item_id):
        r = self.db.execute("SELECT * FROM repeater WHERE id=?", (item_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["sends"] = [dict(x) for x in self.db.execute(
            "SELECT f.id flow_id, s.ts, f.status, f.resp_len, f.duration, f.error FROM repeater_sends s "
            "JOIN flows f ON f.id=s.flow_id WHERE s.item_id=? ORDER BY s.ts DESC LIMIT 200", (item_id,))]
        return d

    def create(self, name, target, raw, base_flow=None):
        now = time.time()
        cur = self.db.execute("INSERT INTO repeater(name,target,raw,created,updated,base_flow) VALUES(?,?,?,?,?,?)",
                              (name[:120], target[:300], raw, now, now, base_flow))
        self.db.commit()
        return cur.lastrowid

    def original(self, item_id):
        """The recorded body the item was made from, for sending its unchanged parts byte for byte."""
        r = self.db.execute("SELECT base_flow FROM repeater WHERE id=?", (item_id,)).fetchone()
        return self.h.req_bytes(r["base_flow"]) if r and r["base_flow"] else None

    def save(self, item_id, name, target, raw):
        self.db.execute("UPDATE repeater SET name=?, target=?, raw=?, updated=? WHERE id=?",
                        (name[:120], target[:300], raw, time.time(), item_id))
        self.db.commit()

    def delete(self, item_id):
        self.db.execute("DELETE FROM repeater_sends WHERE item_id=?", (item_id,))
        self.db.execute("DELETE FROM repeater WHERE id=?", (item_id,))
        self.db.commit()

    def add_send(self, item_id, flow_id):
        self.db.execute("INSERT INTO repeater_sends VALUES(?,?,?)", (item_id, flow_id, time.time()))
        self.db.commit()

    def diff(self, a_id, b_id):
        """Line-by-line difference between two stored responses."""
        def text(fid):
            f = self.h.get(fid)
            if not f:
                return None
            head = ["%s %s" % (f["http_version"] or "", f["status"] if f["status"] is not None else f["error"])]
            head += ["%s: %s" % (k, v) for k, v in f["resp_headers"]]
            body = "(binary content, %d bytes)" % f["resp_body"]["len"] if f["resp_body"]["binary"] else f["resp_body"]["text"]
            return head + [""] + body.split("\n")
        a, b = text(a_id), text(b_id)
        if a is None or b is None:
            return None
        lines = list(difflib.unified_diff(a, b, "response %d" % a_id, "response %d" % b_id, n=3, lineterm=""))
        return {"same": not lines, "lines": lines[:3000], "cut": len(lines) > 3000}
