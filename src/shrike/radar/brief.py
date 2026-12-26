"""Brief watch: keeps dated copies of the active program's brief and scope and shows what changed.

Two sources. Bugcrowd publishes every version of an engagement's brief as public JSON, so those are read from
the platform (a handful of requests per click, through the radar's polite client). For any platform, the brief
text can also be pasted in by hand and is compared with the copy pasted before it. Never touches a target."""
import difflib
import html
import json
import os
import re
import time
from datetime import datetime

from .service import SHARED
from .sources import Http

FOLDER = os.path.join(SHARED, "briefs")
KEEP_TEXTS = 6        # full brief texts kept per program
KEEP_PASTES = 10
MAX_PASTE = 400000
BUGCROWD = re.compile(r"bugcrowd\.com/engagements/([A-Za-z0-9_-]{2,80})", re.I)
BUGCROWD_BARE = re.compile(r"^/?engagements/([A-Za-z0-9_-]{2,80})/?$", re.I)


# Headings in older copies. Read as the new ones, so that a new name never shows up as a change in the brief.
OLD = {"[Beskrivning]": "[Description]", "[Mål, översikt]": "[Targets, overview]", "[Övrig information]": "[Additional information]",
       "[Kända problem] listan är påslagen": "[Known issues] the list is on", "[Kända problem] ingen lista": "[Known issues] no list"}


def _english(line):
    if line.startswith("[Scope] "):
        return re.sub(r"\((i|utanför) scope\)", lambda m: "(in scope)" if m.group(1) == "i" else "(out of scope)", line, count=1)
    return OLD.get(line, line)


def _file(platform, pid):
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", "%s__%s" % (platform, pid))[-120:]
    return os.path.join(FOLDER, name + ".json")


def _load(platform, pid):
    try:
        with open(_file(platform, pid), encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            d["texts"] = {k: [_english(x) for x in v] for k, v in (d.get("texts") or {}).items()}
            return d
    except (OSError, ValueError):
        pass
    return {"platform": platform, "pid": pid, "fetched": 0, "versions": [], "texts": {}, "targets": {}, "known_issues": None,
            "groups": [], "pastes": []}


def _save(d):
    os.makedirs(FOLDER, exist_ok=True)
    path = _file(d["platform"], d["pid"])
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False)
    os.replace(tmp, path)


def _epoch(iso):
    try:
        return datetime.fromisoformat(str(iso).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return 0.0


def plain(markup):
    """HTML or markdown-ish text as plain lines, so two versions can be compared line by line."""
    s = str(markup or "")
    s = re.sub(r"(?is)<(script|style)\b(?:(?!<\1\b).)*?</\1>", "", s)
    s = re.sub(r"(?i)<br\s*/?>|</(p|div|li|h[1-6]|tr|ul|ol|table|blockquote|pre)>", "\n", s)
    s = re.sub(r"(?i)<li\b[^<>]*>", "- ", s)
    s = re.sub(r"<[^>]{0,2000}>", "", s)
    s = html.unescape(s)
    lines = [re.sub(r"[ \t\xa0]+", " ", x).strip() for x in s.replace("\r", "").split("\n")]
    return [x for x in lines if x]


def bugcrowd_slug(active):
    for value in (active.get("url"), active.get("pid")):
        m = BUGCROWD.search(str(value or "")) or BUGCROWD_BARE.match(str(value or ""))
        if m:
            return m.group(1)
    return None


def _rewards(group):
    data = group.get("rewardRangeData") or {}
    parts = []
    for p in ("1", "2", "3", "4", "5"):
        r = data.get(p) or {}
        lo, hi = r.get("min"), r.get("max")
        if lo or hi:
            parts.append("P%s $%s-%s" % (p, lo if lo is not None else "?", hi if hi is not None else "?"))
    return ", ".join(parts)


def _bugcrowd_text(data):
    """(lines, groups, target keys, known issues on/off) from one published brief version."""
    b = data.get("brief") or {}
    lines = ["# " + str(b.get("name") or "")]
    if b.get("tagline"):
        lines.append(str(b["tagline"]).strip())
    for title, key in (("[Description]", "description"), ("[Targets, overview]", "targetsOverview"), ("[Additional information]", "additionalInformation")):
        body = plain(b.get(key))
        if body:
            lines += [title] + body
    groups, keys = [], []
    for g in sorted(data.get("scope") or [], key=lambda x: x.get("sortOrder") or 0):
        name, inside = str(g.get("name") or ""), bool(g.get("inScope"))
        rewards = _rewards(g)
        lines.append("[Scope] %s (%s)%s" % (name, "in scope" if inside else "out of scope", " " + rewards if rewards else ""))
        lines += plain(g.get("descriptionHtml") or g.get("description"))
        targets = []
        for t in sorted(g.get("targets") or [], key=lambda x: x.get("sortOrder") or 0):
            tags = ", ".join(str((x.get("name") if isinstance(x, dict) else x) or "") for x in (t.get("tags") or []))
            row = {"name": str(t.get("name") or ""), "uri": str(t.get("uri") or ""), "category": str(t.get("category") or ""), "tags": tags}
            key = "%s|%s|%s" % (name, row["name"], row["uri"])
            keys.append(key)
            row["key"] = key
            targets.append(row)
            lines.append("- " + " | ".join(x for x in (row["name"], row["uri"], row["category"], tags) if x))
            lines += ["  " + x for x in plain(t.get("description"))]
        groups.append({"name": name, "in_scope": inside, "rewards": rewards, "targets": targets})
    known = data.get("knownIssuesEnabled")
    if known is not None:
        lines.append("[Known issues] " + ("the list is on" if known else "no list"))
    return lines, groups, keys, known


def fetch_bugcrowd(active, http=None, pages=6):
    """Reads the version list and the newest version (and the one before it, once) from Bugcrowd's public JSON."""
    slug = bugcrowd_slug(active)
    if not slug:
        raise ValueError("The address of the program does not look like a Bugcrowd engagement.")
    http = http or Http(pause=1.0)
    base = "https://bugcrowd.com/engagements/%s/changelog" % slug
    versions, seen, page, total_pages, total = [], set(), 1, 1, 0
    while page <= total_pages and page <= pages:
        data, _ = http.get("%s.json?page=%d" % (base, page))
        meta = data.get("paginationMeta") or {}
        total_pages = int(meta.get("totalPages") or 1)
        total = int(meta.get("totalCount") or 0)
        added = 0
        for v in data.get("changelogs") or []:
            if v.get("id") and str(v["id"]) not in seen:
                seen.add(str(v["id"]))
                added += 1
                versions.append({"id": str(v["id"]), "at": _epoch(v.get("publishedAt")), "tags": str(v.get("tags") or ""),
                                 "state": str(v.get("changelogState") or ""), "by": str(v.get("publishedBy") or "")})
        if not added:            # the page number was not honoured: stop instead of reading the same page again
            break
        page += 1
    if not versions:
        raise ValueError("Bugcrowd answered without any versions of the brief.")
    versions.sort(key=lambda v: v["at"], reverse=True)
    d = _load(active.get("platform") or "bugcrowd", active.get("pid") or slug)
    d.update(name=active.get("name") or "", url=active.get("url") or "", slug=slug, versions=versions,
             total=max(total, len(versions)), complete=len(versions) >= total, fetched=time.time())
    for v in versions[:2]:                       # newest, and the one before it for the comparison
        if v["id"] in d["texts"]:
            continue
        doc, _ = http.get("%s/%s.json" % (base, v["id"]))
        lines, groups, keys, known = _bugcrowd_text(doc.get("data") or {})
        d["texts"][v["id"]] = lines
        d["targets"][v["id"]] = keys
        if v is versions[0]:
            d["groups"], d["known_issues"] = groups, known
    if versions[0]["id"] in d["texts"] and not d.get("groups"):
        d["groups"] = []
    keep = {v["id"] for v in versions[:KEEP_TEXTS]}
    d["texts"] = {k: v for k, v in d["texts"].items() if k in keep}
    d["targets"] = {k: v for k, v in d["targets"].items() if k in keep}
    _save(d)
    return d


def paste(active, text):
    """Stores a brief pasted in by hand, for platforms that are not read automatically."""
    text = str(text or "")[:MAX_PASTE]
    lines = plain(text)
    if len(lines) < 3:
        raise ValueError("Paste the whole brief, not just a line.")
    d = _load(active.get("platform") or "eget", active.get("pid") or active.get("name") or "program")
    d.update(name=active.get("name") or "", url=active.get("url") or "")
    if d["pastes"] and d["pastes"][-1]["lines"] == lines:
        d["pastes"][-1]["checked"] = time.time()          # same text as last time: only note that it was read again
    else:
        d["pastes"].append({"at": time.time(), "checked": time.time(), "lines": lines})
    d["pastes"] = d["pastes"][-KEEP_PASTES:]
    _save(d)
    return d


def _diff(old, new, a, b):
    return list(difflib.unified_diff(old, new, a, b, n=1, lineterm=""))[:600]


def state(active):
    """What Shrike knows about the active program's brief. Reads the stored copy only."""
    if not active:
        return {"program": None}
    d = _load(active.get("platform") or "eget", active.get("pid") or active.get("name") or "program")
    now = time.time()
    out = {"program": {"platform": active.get("platform") or "", "pid": active.get("pid") or "", "name": active.get("name") or "",
                       "url": active.get("url") or ""},
           "auto": bool(bugcrowd_slug(active)), "fetched": d.get("fetched") or 0, "versions": d.get("versions") or [],
           "total": d.get("total") or 0, "complete": bool(d.get("complete")), "groups": d.get("groups") or [],
           "known_issues": d.get("known_issues"), "diff": [], "diff_from": 0, "new_targets": [], "paste_diff": [],
           "pastes": [{"at": p["at"], "checked": p.get("checked") or p["at"], "lines": len(p["lines"])} for p in d.get("pastes") or []]}
    vs = out["versions"]
    if vs:
        out["last_change"] = vs[0]["at"]
        out["days_since_change"] = int((now - vs[0]["at"]) // 86400) if vs[0]["at"] else None
        out["first_version"] = min(v["at"] for v in vs if v["at"]) if any(v["at"] for v in vs) else 0
        out["changes_30d"] = sum(1 for v in vs if v["at"] and now - v["at"] < 30 * 86400)
    if len(vs) >= 2 and vs[0]["id"] in d["texts"] and vs[1]["id"] in d["texts"]:
        out["diff"] = _diff(d["texts"][vs[1]["id"]], d["texts"][vs[0]["id"]], "previous version", "latest version")
        out["diff_from"] = vs[1]["at"]
        before = set(d["targets"].get(vs[1]["id"]) or [])
        out["new_targets"] = [k for k in d["targets"].get(vs[0]["id"]) or [] if k not in before]
    fresh = set(out["new_targets"])
    for g in out["groups"]:
        for t in g["targets"]:
            t["new"] = t.get("key") in fresh
    ps = d.get("pastes") or []
    if len(ps) >= 2:
        out["paste_diff"] = _diff(ps[-2]["lines"], ps[-1]["lines"], "previous copy", "latest copy")
    return out


def lines(active):
    """The newest text Shrike holds of the program's own page, as lines. Empty if none has been fetched or pasted."""
    if not active:
        return []
    d = _load(active.get("platform") or "eget", active.get("pid") or active.get("name") or "program")
    newest = next((d["texts"][v["id"]] for v in d.get("versions") or [] if v["id"] in d["texts"]), [])
    pasted = d["pastes"][-1]["lines"] if d.get("pastes") else []
    return newest + pasted
