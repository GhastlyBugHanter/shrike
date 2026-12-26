"""Named sessions (account A, account B, ...): the headers that make a request belong to that account."""
import json
import urllib.parse
import re
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, headers TEXT, control TEXT, updated REAL);
"""
SESSION_NAME = re.compile(r"^(cookie|authorization|proxy-authorization|auth)$|csrf|xsrf|token|session|api-?key|access-?key|jwt|^x-auth|-auth(-|$)", re.I)


def parse_headers(text):
    out = []
    for ln in (text or "").replace("\r\n", "\n").split("\n"):
        if ":" in ln and ln.strip():
            k, v = ln.split(":", 1)
            if k.strip():
                out.append([k.strip(), v.strip()])
    return out


def session_headers(flow):
    """The headers in a stored request that look like they carry the login."""
    return [[k, v] for k, v in flow["req_headers"] if SESSION_NAME.search(k)]


class Accounts:
    def __init__(self, history):
        self.db = history.db
        self.db.executescript(SCHEMA)
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(accounts)")}
        for col in ("refresh_target", "refresh_raw", "token_regex", "token_header", "program", "hosts"):
            if col not in cols:                        # session renewal, added later
                self.db.execute("ALTER TABLE accounts ADD COLUMN %s TEXT DEFAULT ''" % col)
        self.db.commit()

    def all(self):
        out = []
        for r in self.db.execute("SELECT * FROM accounts ORDER BY name"):
            d = dict(r)
            d["headers"] = json.loads(d["headers"] or "[]")
            out.append(d)
        return out

    def get(self, acc_id):
        return next((a for a in self.all() if a["id"] == acc_id), None)

    def save(self, acc_id, name, headers, control, program=None, hosts=None):
        row = (name.strip()[:60] or "Account", json.dumps(headers), (control or "").strip()[:500], time.time())
        if acc_id:
            self.db.execute("UPDATE accounts SET name=?, headers=?, control=?, updated=? WHERE id=?", row + (acc_id,))
        else:
            acc_id = self.db.execute("INSERT INTO accounts(name,headers,control,updated) VALUES(?,?,?,?)", row).lastrowid
        if hosts is not None:
            self.db.execute("UPDATE accounts SET hosts=? WHERE id=?", (" ".join(re.split(r"[\s,]+", hosts.strip().lower()))[:1000], acc_id))
        if program is not None:
            self.db.execute("UPDATE accounts SET program=? WHERE id=?", (program, acc_id))
        self.db.commit()
        return acc_id

    def set_headers(self, acc_id, headers):
        self.db.execute("UPDATE accounts SET headers=?, updated=? WHERE id=?", (json.dumps(headers), time.time(), acc_id))
        self.db.commit()

    def set_refresh(self, acc_id, target, raw, token_regex, token_header):
        if token_regex:
            try:
                re.compile(token_regex)
            except re.error as e:
                raise ValueError("The token pattern is not a valid regular expression: %s" % e)
        if token_header and ("{token}" not in token_header or ":" not in token_header):
            raise ValueError("The token header must look like Authorization: Bearer {token}")
        self.db.execute("UPDATE accounts SET refresh_target=?, refresh_raw=?, token_regex=?, token_header=? WHERE id=?",
                        (target or "", raw or "", (token_regex or "")[:500], (token_header or "")[:300], acc_id))
        self.db.commit()

    def delete(self, acc_id):
        self.db.execute("DELETE FROM accounts WHERE id=?", (acc_id,))
        self.db.commit()

    def fits(self, account, program, host=None):
        """'' if the account may be used on this program, else why not. A login is never sent to another program."""
        own = account.get("program") or ""
        if own == program:
            allowed = (account.get("hosts") or "").split()
            if host and allowed and not any(host == a or a.startswith("*.") and host.endswith(a[1:]) for a in allowed):
                return "Account %s may only be sent to %s, not to %s." % (account["name"], ", ".join(allowed), host)
            return ""
        if not own:
            return ("Account %s was saved before accounts belonged to a program. Open it under Accounts and click "
                    "Save account to tie it to the program chosen now." % account["name"])
        return "Account %s belongs to another program (%s), so its login is not sent here." % (account["name"], own)

    def session_names(self):
        """Every header name any account uses - these are stripped before another account's are put on."""
        return {k.lower() for a in self.all() for k, _ in a["headers"]}


def wrong_program(control, gate):
    """'' or why this login should not be tied to the chosen program: its check address belongs somewhere else."""
    host = urllib.parse.urlsplit(control.strip()).hostname or ""
    if not host or not gate.defined() or gate.in_scope(host, urllib.parse.urlsplit(control.strip()).path or "/"):
        return ""
    name = (gate.d.get("active") or {}).get("name") or "the chosen program"
    return ("Not saved. The check address is on %s, which is not in scope for %s, so this login seems to belong to another program. "
            "Choose that program first, or click New account." % (host, name))
