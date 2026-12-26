"""Where program lists come from. Only platform APIs and public lists - never the targets."""
import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import List, Optional, Tuple

UA = "shrike-radar/0.1 (personal scope watcher)"
DUMP = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/%s_data.json"


@dataclass
class Program:
    pid: str
    name: str
    url: str
    bounty: bool
    open: bool
    scopes: Optional[List[Tuple[str, str]]] = None  # None = fetch with detail()
    fingerprint: Optional[str] = None               # changes when the program page changes


MAX_ANSWER = 64 * 1024 * 1024


class _Stay(urllib.request.HTTPRedirectHandler):
    """A request that carries your API token is never sent on to another address."""
    def redirect_request(self, *a):
        return None


class NotModified(Exception):
    pass


class Http:
    """Small polite client: one request at a time, a pause per host, backs off on 429."""

    def __init__(self, pause=0.6):
        self.pause = pause
        self._last = {}

    def get(self, url, headers=None, etag=None, pause=None):
        host = urllib.parse.urlsplit(url).netloc
        wait = (pause or self.pause) - (time.time() - self._last.get(host, 0))
        if wait > 0:
            time.sleep(wait)
        h = {"User-Agent": UA, "Accept": "application/json"}
        h.update(headers or {})
        if etag:
            h["If-None-Match"] = etag
        for attempt in (1, 2):
            self._last[host] = time.time()
            try:
                go = urllib.request.build_opener(_Stay).open if any(k.lower() == "authorization" for k in h) else urllib.request.urlopen
                with go(urllib.request.Request(url, headers=h), timeout=40) as r:
                    raw = r.read(MAX_ANSWER + 1)
                    if len(raw) > MAX_ANSWER:
                        raise ValueError("The answer from %s is larger than %d MB." % (host, MAX_ANSWER // 1048576))
                    return json.loads(raw.decode("utf-8")), r.headers.get("ETag")
            except urllib.error.HTTPError as e:
                if e.code == 304:
                    raise NotModified()
                if e.code == 429 and attempt == 1:
                    try:
                        delay = min(int(e.headers.get("Retry-After", "60")), 120)
                    except ValueError:
                        delay = 60
                    time.sleep(delay)
                    continue
                raise


def _first(d, *keys):
    for k in keys:
        v = d.get(k)
        if v:
            return str(v).strip()
    return ""


def _money(v):
    if isinstance(v, dict):
        v = v.get("value")
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def _rows(items, *ident_keys, type_key="type"):
    out = []
    for t in items or []:
        if t.get("eligible_for_submission") is False:
            continue
        ident = _first(t, *ident_keys)
        if ident:
            out.append((ident, str(t.get(type_key) or "")))
    return out


class DumpSource:
    """Public bounty-targets-data lists (refreshed about every half hour). No login."""
    kind = "dump"

    def __init__(self, platform, http, store=None):
        self.platform, self.http, self.store = platform, http, store

    def list(self):
        key = "etag:" + self.platform
        etag = self.store.meta(key) if self.store else None
        try:
            data, new_etag = self.http.get(DUMP % self.platform, etag=etag)
        except NotModified:
            return None
        progs = [p for p in (self._parse(x) for x in data) if p and p.pid]
        self._pending_etag = (key, new_etag)
        return progs

    def done(self):
        key, etag = getattr(self, "_pending_etag", (None, None))
        if self.store and key and etag:
            self.store.set_meta(key, etag)

    def _parse(self, x):
        ins = (x.get("targets") or {}).get("in_scope")
        p = self.platform
        if p == "hackerone":
            return Program(_first(x, "handle"), _first(x, "name"), _first(x, "url"),
                           bool(x.get("offers_bounties")), x.get("submission_state") == "open",
                           _rows(ins, "asset_identifier", type_key="asset_type"))
        if p == "bugcrowd":
            return Program(_first(x, "url"), _first(x, "name"), _first(x, "url"),
                           _money(x.get("max_payout")) > 0, True,
                           _rows(ins, "target", "uri", "name"))
        if p == "intigriti":
            return Program(_first(x, "id"), _first(x, "name"), _first(x, "url"),
                           _money(x.get("max_bounty")) > 0, x.get("status") == "open",
                           _rows(ins, "endpoint"))
        if p == "yeswehack":
            pid = _first(x, "id")
            return Program(pid, _first(x, "name"), "https://yeswehack.com/programs/" + pid,
                           _money(x.get("max_bounty")) > 0, not x.get("disabled"),
                           _rows(ins, "target"))
        return None


class YesWeHackApi:
    """YesWeHack's own program API. Public programs need no login."""
    platform, kind = "yeswehack", "api"
    BASE = "https://api.yeswehack.com/programs"

    def __init__(self, http):
        self.http = http

    def list(self):
        out, page, pages = [], 1, 1
        while page <= pages and page <= 50:
            data, _ = self.http.get("%s?page=%d" % (self.BASE, page))
            pages = int((data.get("pagination") or {}).get("nb_pages") or 1)
            for x in data.get("items") or []:
                slug = _first(x, "slug")
                if not slug:
                    continue
                out.append(Program(
                    slug, _first(x, "title"), "https://yeswehack.com/programs/" + slug,
                    bool(x.get("bounty")), not (x.get("disabled") or x.get("archived")),
                    None, "%s|%s" % (x.get("last_update_at"), x.get("scopes_count"))))
            page += 1
        return out

    def detail(self, prog):
        data, _ = self.http.get("%s/%s" % (self.BASE, urllib.parse.quote(prog.pid)))
        return _rows(data.get("scopes"), "scope", type_key="scope_type")

    def done(self):
        pass


class BugcrowdNew:
    """Bugcrowd's own public list, newest first. One request per round, no login. Only the first page is read, so it
    finds new programs early; everything else (closing, scope changes) still comes from the public dump."""
    platform, kind, partial = "bugcrowd", "api", True
    URL = "https://bugcrowd.com/engagements.json?category=bug_bounty&page=1&sort_by=starts&sort_direction=desc"

    def __init__(self, http):
        self.http = http

    def list(self):
        data, _ = self.http.get(self.URL)
        out = []
        for x in data.get("engagements") or []:
            path = _first(x, "briefUrl")
            if not path.startswith("/engagements/") or x.get("isDemo"):
                continue
            top = _first(x.get("rewardSummary") or {}, "maxReward")
            url = "https://bugcrowd.com" + path
            out.append(Program(url, _first(x, "name"), url, "$" in top and any(c in "123456789" for c in top),
                               x.get("accessStatus") == "open"))
        if not out:
            raise ValueError("Bugcrowd's list came back empty or in a new format")
        return out

    def detail(self, prog):
        from . import brief
        d = brief.fetch_bugcrowd({"platform": "bugcrowd", "pid": prog.pid, "name": prog.name, "url": prog.url}, self.http)
        return [(t["uri"] or t["name"], t["category"]) for g in d["groups"] if g["in_scope"]
                for t in g["targets"] if t["uri"] or t["name"]]

    def done(self):
        pass


class HackerOneApi:
    """HackerOne's official Hacker API. Needs your own API username + token."""
    platform, kind = "hackerone", "api"
    BASE = "https://api.hackerone.com/v1/hackers/programs"

    def __init__(self, http, username, token):
        self.http = http
        cred = base64.b64encode(("%s:%s" % (username, token)).encode()).decode()
        self.h = {"Authorization": "Basic " + cred}

    def list(self):
        out, page = [], 1
        while page <= 100:
            data, _ = self.http.get("%s?page%%5Bnumber%%5D=%d&page%%5Bsize%%5D=100" % (self.BASE, page),
                                    headers=self.h)
            rows = data.get("data") or []
            for x in rows:
                a = x.get("attributes") or {}
                handle = _first(a, "handle")
                if handle:
                    out.append(Program(handle, _first(a, "name"), "https://hackerone.com/" + handle,
                                       bool(a.get("offers_bounties")), a.get("submission_state") == "open"))
            if len(rows) < 100:
                break
            page += 1
        return out

    def detail(self, prog):
        out, page = [], 1
        while page <= 20:
            url = "%s/%s/structured_scopes?page%%5Bnumber%%5D=%d&page%%5Bsize%%5D=100" % (
                self.BASE, urllib.parse.quote(prog.pid), page)
            data, _ = self.http.get(url, headers=self.h, pause=1.3)  # limit: 50 per minute
            rows = [x.get("attributes") or {} for x in data.get("data") or []]
            out += _rows(rows, "asset_identifier", type_key="asset_type")
            if len(rows) < 100:
                break
            page += 1
        return out

    def done(self):
        pass


class IntigritiApi:
    """Intigriti's researcher API (beta). Needs your own personal access token.
    NOT yet tried against the live API - field names follow the published v1 reference. If it fails, the public
    list is used for that round and the error is shown in the app."""
    platform, kind = "intigriti", "api"
    BASE = "https://api.intigriti.com/external/researcher/v1/programs"

    def __init__(self, http, token):
        self.http = http
        self.h = {"Authorization": "Bearer " + token}

    @staticmethod
    def _val(v):
        return (v.get("value") if isinstance(v, dict) else v) or ""

    def list(self):
        out, offset = [], 0
        while offset < 5000:
            data, _ = self.http.get("%s?limit=500&offset=%d" % (self.BASE, offset), headers=self.h)
            rows = data.get("records") or []
            for x in rows:
                pid = _first(x, "id")
                if not pid:
                    continue
                url = _first(x.get("webLinks") or {}, "detail") or "https://app.intigriti.com/researcher/programs"
                out.append(Program(pid, _first(x, "name"), url, _money(x.get("maxBounty")) > 0,
                                   str(self._val(x.get("status"))).lower() == "open"))
            offset += len(rows)
            if not rows or offset >= int(data.get("maxCount") or 0):
                break
        return out

    def detail(self, prog):
        data, _ = self.http.get("%s/%s" % (self.BASE, urllib.parse.quote(prog.pid)), headers=self.h)
        out = []
        for t in ((data.get("domains") or {}).get("content")) or []:
            tier = str(self._val(t.get("tier"))).lower()
            ident = _first(t, "endpoint")
            if ident and "out of scope" not in tier:
                out.append((ident, str(self._val(t.get("type")))))
        return out

    def done(self):
        pass
