"""Target map: what each host has shown so far, built from the history."""
import json
import re
import urllib.parse

ID_LIKE = re.compile(r"^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{22,})$", re.I)


def shape(path):
    """'/v2/files/12?x=1' -> ('/v2/files/{id}', ['x']): ids collapsed so one endpoint is one row."""
    p = urllib.parse.urlsplit(path)
    parts = ["{id}" if ID_LIKE.match(seg) else seg for seg in p.path.split("/")]
    return "/".join(parts) or "/", sorted({k for k, _ in urllib.parse.parse_qsl(p.query, keep_blank_values=True)})


def hosts(history):
    return [{"host": r["host"], "requests": r["n"]} for r in history.db.execute(
        "SELECT host, COUNT(*) n FROM flows GROUP BY host ORDER BY n DESC LIMIT 300")]


def endpoints(history, host):
    rows = {}
    for r in history.db.execute(
            "SELECT id, method, path, status, mime, req_headers, req_body FROM flows WHERE host=? ORDER BY id", (host,)):
        path, params = shape(r["path"])
        e = rows.setdefault(path, {"path": path, "methods": set(), "statuses": set(), "params": set(), "body_keys": set(),
                                   "count": 0, "last": 0, "types": set()})
        e["methods"].add(r["method"])
        if r["status"] is not None:
            e["statuses"].add(r["status"])
        e["params"].update(params)
        e["count"] += 1
        e["last"] = r["id"]
        if r["mime"]:
            e["types"].add(r["mime"])
        body = bytes(r["req_body"] or b"")[:20000]
        if body[:1] in (b"{", b"["):
            try:
                data = json.loads(body.decode("utf-8", "replace"))
                if isinstance(data, dict):
                    e["body_keys"].update(str(k) for k in list(data)[:40])
            except ValueError:
                pass
        elif b"=" in body and b"\x00" not in body and len(body) < 4000:
            e["body_keys"].update(k for k, _ in urllib.parse.parse_qsl(body.decode("utf-8", "replace"))[:40])
    out = []
    for e in sorted(rows.values(), key=lambda x: x["path"]):
        out.append({"path": e["path"], "methods": sorted(e["methods"]), "statuses": sorted(e["statuses"]), "params": sorted(e["params"]),
                    "body_keys": sorted(e["body_keys"]), "count": e["count"], "last": e["last"], "types": sorted(e["types"])[:3]})
    return out
