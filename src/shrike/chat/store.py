"""Conversations and their messages, kept in the history database beside everything else."""
import json
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS chat_convs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, session_id TEXT, model TEXT, created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS chat_msgs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, conv INT, ts REAL, role TEXT, kind TEXT, text TEXT, meta TEXT);
CREATE INDEX IF NOT EXISTS chat_msgs_conv ON chat_msgs(conv, id);
"""


class ChatStore:
    def __init__(self, db):
        self.db = db
        self.db.executescript(SCHEMA)

    def convs(self):
        return [dict(r) for r in self.db.execute(
            "SELECT id, title, model, created, updated, session_id IS NOT NULL AND session_id<>'' AS resumable "
            "FROM chat_convs ORDER BY updated DESC LIMIT 200")]

    def conv(self, conv_id):
        r = self.db.execute("SELECT * FROM chat_convs WHERE id=?", (conv_id,)).fetchone()
        return dict(r) if r else None

    def new(self, title, model):
        now = time.time()
        cid = self.db.execute("INSERT INTO chat_convs(title,session_id,model,created,updated) VALUES(?,?,?,?,?)",
                              (title[:120] or "Ny chatt", "", model, now, now)).lastrowid
        self.db.commit()
        return cid

    def set_session(self, conv_id, session_id, model=None):
        self.db.execute("UPDATE chat_convs SET session_id=?, model=COALESCE(?, model), updated=? WHERE id=?",
                        (session_id, model, time.time(), conv_id))
        self.db.commit()

    def rename(self, conv_id, title):
        self.db.execute("UPDATE chat_convs SET title=? WHERE id=?", (title[:120], conv_id))
        self.db.commit()

    def delete(self, conv_id):
        self.db.execute("DELETE FROM chat_msgs WHERE conv=?", (conv_id,))
        self.db.execute("DELETE FROM chat_convs WHERE id=?", (conv_id,))
        self.db.commit()

    def add(self, conv_id, role, kind, text, meta=None):
        mid = self.db.execute("INSERT INTO chat_msgs(conv,ts,role,kind,text,meta) VALUES(?,?,?,?,?,?)",
                              (conv_id, time.time(), role, kind, text, json.dumps(meta or {}, ensure_ascii=False))).lastrowid
        self.db.execute("UPDATE chat_convs SET updated=? WHERE id=?", (time.time(), conv_id))
        self.db.commit()
        return mid

    def messages(self, conv_id, since=0):
        out = []
        for r in self.db.execute("SELECT id, ts, role, kind, text, meta FROM chat_msgs WHERE conv=? AND id>? ORDER BY id LIMIT 2000",
                                 (conv_id, since)):
            d = dict(r)
            try:
                d["meta"] = json.loads(d["meta"] or "{}")
            except ValueError:
                d["meta"] = {}
            out.append(d)
        return out
