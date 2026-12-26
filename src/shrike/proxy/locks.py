"""Locks on the traffic behind a report. While a report is open, its requests can be neither deleted nor masked.

The lock is part of the database itself (triggers), so no page, job or background cleaning can get around it.
A lock names a report and covers hosts, with everything under them, and requests labelled with a program."""
import json
import re
import time

# x is the table or row a condition looks at.
_COND = ("EXISTS(SELECT 1 FROM locks l WHERE {only}((l.kind='host' AND (lower({x}.host)=l.value OR substr(lower({x}.host),-length(l.value)-1)='.'||l.value)) "
         "OR (l.kind='program' AND {x}.program=l.value)))")
_ROW = _COND.format(x="flows", only="")
# The same question for a whole table: the hosts are compared once, from the index, and not again for every request.
LOCKED = ("((flows.host IS NOT NULL AND flows.host IN (SELECT h.host FROM (SELECT DISTINCT host FROM flows) h JOIN locks l ON l.kind='host' "
          "AND (lower(h.host)=l.value OR substr(lower(h.host),-length(l.value)-1)='.'||l.value))) "
          "OR (flows.program IS NOT NULL AND flows.program IN (SELECT value FROM locks WHERE kind='program')))")
_SAY = "SELECT RAISE(ABORT,'This request belongs to a locked report, so it was not changed.')"
SCHEMA = """
CREATE TABLE IF NOT EXISTS locks(name TEXT, kind TEXT, value TEXT, created REAL, PRIMARY KEY(name, kind, value));
CREATE TRIGGER IF NOT EXISTS lock_delete BEFORE DELETE ON flows WHEN %s BEGIN %s; END;
CREATE TRIGGER IF NOT EXISTS lock_change BEFORE UPDATE OF host, path, req_headers, req_body, resp_headers ON flows
  WHEN (NEW.host IS NOT OLD.host OR NEW.path IS NOT OLD.path OR NEW.req_headers IS NOT OLD.req_headers OR NEW.req_body IS NOT OLD.req_body
        OR OLD.status IS NOT NULL AND NEW.resp_headers IS NOT OLD.resp_headers) AND %s BEGIN %s; END;
CREATE TRIGGER IF NOT EXISTS lock_ws BEFORE DELETE ON ws WHEN EXISTS(SELECT 1 FROM flows WHERE flows.id=OLD.flow_id AND %s) BEGIN %s; END;
""" % (_COND.format(x="OLD", only=""), _SAY, _COND.format(x="OLD", only=""), _SAY, _ROW, _SAY)
HOST = re.compile(r"(?=.{4,253}$)[a-z0-9_-]+(\.[a-z0-9_-]+)+")


def setup(db):
    db.executescript(SCHEMA)


def base(pattern):
    """'*.x.com' and 'shop-*.x.com' both lock everything under x.com."""
    return pattern.lower().rsplit("*", 1)[-1].strip(".")


def add(db, name, hosts=(), programs=()):
    name = re.sub(r"\s+", " ", str(name or "")).strip()[:80]
    if not name:
        raise ValueError("Write which report the lock is for.")
    rows = {("host", base(h)) for h in hosts if HOST.fullmatch(base(h))} | {("program", p) for p in programs if p}
    if not rows:
        raise ValueError("There is nothing to lock. Choose a host, or a program under Scope and rules.")
    db.executemany("INSERT OR IGNORE INTO locks(name,kind,value,created) VALUES(?,?,?,?)", [(name, k, v, time.time()) for k, v in sorted(rows)])
    db.commit()
    return name


def remove(db, name):
    n = db.execute("DELETE FROM locks WHERE name=?", (name,)).rowcount
    db.commit()
    if not n:
        raise ValueError("That lock does not exist.")


def listing(db):
    out = {}
    for name, kind, value, created in db.execute("SELECT name, kind, value, created FROM locks ORDER BY created, value"):
        x = out.setdefault(name, {"name": name, "created": created, "hosts": []})
        if kind == "host":
            x["hosts"].append(value)
    hosts = [(h or "", n) for h, n in db.execute("SELECT host, COUNT(*) FROM flows GROUP BY host")]
    for name, x in out.items():
        mine = [h for h, _ in hosts if any(h.lower() == v or h.lower().endswith("." + v) for v in x["hosts"])]
        x["requests"] = sum(n for h, n in hosts if h in set(mine))
        x["requests"] += db.execute("SELECT COUNT(*) FROM flows WHERE program IN (SELECT value FROM locks WHERE kind='program' AND name=?) "
                                    "AND COALESCE(host,'') NOT IN (SELECT value FROM json_each(?))", (name, json.dumps(mine))).fetchone()[0]
    return list(out.values())


def covers(db, host):
    host = (host or "").lower()
    return any(host == v or host.endswith("." + v) for (v,) in db.execute("SELECT value FROM locks WHERE kind='host'"))
