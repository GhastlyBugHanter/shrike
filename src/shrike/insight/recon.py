"""Recon help: pulls paths, hosts and parameter names out of stored JavaScript, HTML and JSON. Nothing is sent."""
import re
import urllib.parse

from .sitemap import shape

URL = re.compile(r"""https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?(?:/[^\s"'`<>\\)]*)?""")
PATH = re.compile(r"""["'`](/(?:[A-Za-z0-9_.~{}:$-]+/)*[A-Za-z0-9_.~{}:$-]+/?(?:\?[^"'`\s<>]{0,120})?)["'`]""")
SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|map|mp4|webp|avif)(\?|$)", re.I)
PARAM = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_.\[\]-]{0,40})=")
MAX_TEXT = 300 * 1024


def extract(text):
    """Returns (paths, urls) found in one body."""
    urls = {u.rstrip(".,;") for u in URL.findall(text)}
    paths = set()
    for p in PATH.findall(text):
        if len(p) < 3 or p.startswith("//") or SKIP_EXT.search(p) or not re.search(r"[A-Za-z]{2}", p):
            continue
        paths.add(p)
    return paths, urls


def analyse(history, host, gate=None, limit=1500):
    """Everything the host's own stored answers mention, compared with what has actually been requested."""
    seen = set()
    for r in history.db.execute("SELECT DISTINCT path FROM flows WHERE host=?", (host,)):
        seen.add(shape(r["path"])[0])
    paths, hosts_found, params = {}, {}, {}
    ids = [r[0] for r in history.db.execute(
        "SELECT id FROM flows WHERE host=? AND status IS NOT NULL AND (mime LIKE '%javascript%' OR mime LIKE '%html%' OR mime LIKE '%json%') "
        "ORDER BY id DESC LIMIT ?", (host, limit))]
    for fid in ids:
        f = history.get(fid)
        if not f or f["resp_body"]["binary"]:
            continue
        text = f["resp_body"]["text"][:MAX_TEXT]
        found_paths, found_urls = extract(text)
        for u in found_urls:
            parts = urllib.parse.urlsplit(u)
            name = (parts.hostname or "").lower()
            if not name:
                continue
            hosts_found.setdefault(name, fid)
            if name == host and parts.path and not SKIP_EXT.search(parts.path):
                found_paths.add(parts.path + ("?" + parts.query if parts.query else ""))
        for p in found_paths:
            for name in PARAM.findall(p):
                params.setdefault(name, fid)
            key = shape(p)[0]
            paths.setdefault(key, fid)
        for name in PARAM.findall(text[:100000]):
            params.setdefault(name, fid)
    return {
        "read": len(ids),
        "paths": [{"path": p, "seen": p in seen, "source": fid} for p, fid in sorted(paths.items())][:3000],
        "hosts": [{"host": n, "source": fid, "in_scope": bool(gate and gate.defined() and gate.in_scope(n)), "known": n == host}
                  for n, fid in sorted(hosts_found.items())][:1000],
        "params": [{"name": n, "source": fid} for n, fid in sorted(params.items())][:1500],
    }
