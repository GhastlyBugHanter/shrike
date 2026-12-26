"""What you write down about a program while testing it."""
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS ws_items(
  id INTEGER PRIMARY KEY AUTOINCREMENT, program TEXT, kind TEXT, text TEXT, state TEXT, flow_id INT,
  created REAL, updated REAL);
CREATE INDEX IF NOT EXISTS ws_items_program ON ws_items(program);
CREATE TABLE IF NOT EXISTS ws_notes(program TEXT PRIMARY KEY, name TEXT, rules TEXT, updated REAL);
"""
KINDS = {"lead": ("open", "candidate", "closed"), "avoid": ("",), "cleanup": ("todo", "done"), "saved": ("",)}
GENERAL = "allmant"


def program_key(active):
    return "%s:%s" % (active["platform"], active["pid"]) if active else GENERAL


class Workspace:
    def __init__(self, history):
        self.db = history.db
        self.db.executescript(SCHEMA)

    def programs(self):
        return [dict(r, name="General" if r["program"] == GENERAL else r["name"]) for r in self.db.execute(
            "SELECT n.program, n.name, (SELECT COUNT(*) FROM ws_items i WHERE i.program=n.program) items "
            "FROM ws_notes n ORDER BY n.updated DESC")]

    def touch(self, program, name):
        """Makes sure the program has a page, and keeps its display name current."""
        r = self.db.execute("SELECT name FROM ws_notes WHERE program=?", (program,)).fetchone()
        if r and r["name"] == name:
            return                     # nothing to write, so opening the page never waits for a busy database
        self.db.execute("INSERT INTO ws_notes(program,name,rules,updated) VALUES(?,?,?,?) "
                        "ON CONFLICT(program) DO UPDATE SET name=excluded.name", (program, name, "", time.time()))
        self.db.commit()

    def page(self, program):
        n = self.db.execute("SELECT * FROM ws_notes WHERE program=?", (program,)).fetchone()
        items = {k: [] for k in KINDS}
        for r in self.db.execute(
                "SELECT i.*, f.method, f.host, f.path, f.status FROM ws_items i LEFT JOIN flows f ON f.id=i.flow_id "
                "WHERE i.program=? ORDER BY i.created", (program,)):
            if r["kind"] in items:
                items[r["kind"]].append(dict(r))
        return {"program": program, "name": n["name"] if n else "", "rules": n["rules"] if n else "", "items": items}

    def set_rules(self, program, text):
        self.db.execute("UPDATE ws_notes SET rules=?, updated=? WHERE program=?", (text[:20000], time.time(), program))
        self.db.commit()

    def save_item(self, program, kind, text, item_id=0, state=None, flow_id=None):
        if kind not in KINDS:
            raise ValueError("Unknown kind of entry.")
        text = (text or "").strip()[:2000]
        now = time.time()
        if item_id:
            row = self.db.execute("SELECT * FROM ws_items WHERE id=? AND program=?", (item_id, program)).fetchone()
            if not row:
                raise ValueError("The entry does not exist.")
            state = state if state in KINDS[row["kind"]] else row["state"]
            self.db.execute("UPDATE ws_items SET text=?, state=?, updated=? WHERE id=?", (text, state, now, item_id))
        else:
            if not text and kind != "saved":
                raise ValueError("Write something first.")
            state = state if state in KINDS[kind] else KINDS[kind][0]
            item_id = self.db.execute("INSERT INTO ws_items(program,kind,text,state,flow_id,created,updated) VALUES(?,?,?,?,?,?,?)",
                                      (program, kind, text, state, flow_id, now, now)).lastrowid
        self.db.execute("UPDATE ws_notes SET updated=? WHERE program=?", (now, program))
        self.db.commit()
        return item_id

    def delete_item(self, program, item_id):
        self.db.execute("DELETE FROM ws_items WHERE id=? AND program=?", (item_id, program))
        self.db.commit()
