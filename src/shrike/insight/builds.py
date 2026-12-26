"""New code on a target, seen first: keeps a copy of the public script files and compares every new build with the last.

One GET per watched page when nothing has changed. On a new build, one GET per script file. It never logs in, never sends
cookies, never sends a refused request again, and stops at a robot check instead of working around it. Only the hosts
written on the watched target are contacted, redirects included, and the requests count towards the program's speed limit."""
import datetime
import hashlib
import http.client
import itertools
import json
import os
import re
import ssl
import threading
import time
import urllib.parse

from .. import instances, net
from ..radar.service import ROOT, SHARED
from ..scope.gate import marker_header
from ..scope.pace import Pacer

SETTINGS = os.path.join(ROOT, "watch.json")
FOLDER = os.path.join(SHARED, "builds")
REPORTS = os.path.join(ROOT, "reports")
LOCK = os.path.join(SHARED, "watch.lock")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,50}")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

JS_REF = re.compile(r'''["'`]((?:\./|\.\./|/)?(?:[A-Za-z0-9_.\-]+/)*[A-Za-z0-9_.\-]+\.m?js)["'`]''')
SCRIPT_SRC = re.compile(r'''(?:src|href)\s*=\s*["']([^"']{1,2000})["']''', re.I)
SCRIPT = re.compile(r"(.+\.m?js)(?:\?.*)?", re.I | re.S)
CALL = re.compile(r'''\.(get|post|put|patch|delete)\(\s*+(?=["'`])''')
QUOTED = re.compile(r'''(["'`])((?:\\.|(?!\1)[^\\\n]){0,600})\1''')
MOST_CALLS = 20000          # looked at in one file, one at a time, so a huge file never holds up the rest of Shrike
BUILD_VER = re.compile(r'/builds?/([0-9][0-9A-Za-z.\-]*)/')
FLAG_CALL = re.compile(r'''\(\s*["']([a-z0-9]+(?:_[a-z0-9]+){2,})["']\s*,\s*!?[01]\s*\)''')
WORDS = ("refund", "invoice", "checkout", "payment", "wallet", "address", "delivery", "ssn", "passport",
         "password", "otp", "token", "invite", "invitation", "impersonat", "admin", "gift", "free", "complimentary")


class Stop(Exception):
    """This target is left alone until next time."""


class Net:
    """Fetches one target's public files, at its pace and only from its hosts."""

    def __init__(self, cfg, stop=None):
        self.headers = {"User-Agent": UA, "Accept": "*/*"}
        self.headers.update(cfg.get("header") or {})
        self.allowed = {h.lower() for h in cfg["allowed_hosts"]}
        self.max_bytes = int(cfg.get("max_file_mb", 12)) * 1024 * 1024
        self.key, self.rate = cfg.get("program") or "watch:" + ",".join(sorted(self.allowed)), min(max(float(cfg.get("rate_per_s", 2)), 0.1), 10)
        self.pacer, self.stop, self.sent, self.ctx = Pacer(os.path.join(SHARED, "pace.sqlite")), stop or (lambda: False), 0, ssl.create_default_context()

    def get(self, url, hops=3):
        u = urllib.parse.urlsplit(url)
        host = (u.hostname or "").lower()
        if u.scheme not in ("http", "https") or host not in self.allowed:
            raise Stop("%s is not one of the hosts you allowed, so it was not contacted" % (host or url[:80]))
        if not self.pacer.wait(self.key, self.rate, 1, self.stop):
            raise Stop("traffic is paused")
        self.sent += 1
        port = u.port or (443 if u.scheme == "https" else 80)
        conn = http.client.HTTPSConnection(host, port, timeout=40, context=self.ctx) if u.scheme == "https" else http.client.HTTPConnection(host, port, timeout=40)
        try:
            conn.connect()
            net.check(conn.sock)
            conn.request("GET", urllib.parse.quote((u.path or "/") + ("?" + u.query if u.query else ""), safe="/?&=%:@!$'()*+,;~[]"), headers=dict(self.headers, **{"Accept-Encoding": "gzip"}))
            r = conn.getresponse()
            if r.status in (301, 302, 303, 307, 308) and r.getheader("Location"):
                if hops <= 0:
                    raise Stop("too many redirects")
                return self.get(urllib.parse.urljoin(url, r.getheader("Location")), hops - 1)       # checked above before it is contacted
            body = net.unpack(r.read(self.max_bytes + 1), r.getheader("Content-Encoding"), self.max_bytes)
            return r.status, body[:self.max_bytes], r.getheader("Content-Type") or ""
        except http.client.HTTPException as e:
            raise OSError("%s: %s" % (type(e).__name__, e))
        finally:
            conn.close()


def looks_like_challenge(status, body):
    head = body[:3000].lower()
    return status in (403, 429, 503) and (b"just a moment" in head or b"cf-chl" in head or b"captcha" in head)


def text(b):
    return b.decode("utf-8", "replace")


def norm_route(s):
    s = re.sub(r"\$\{[^}]*\}", "{}", s)
    s = s.split("?")[0]
    return s.strip()


def is_route(s):
    if not s or len(s) > 160 or " " in s or s.startswith(("http", "data:", "#", ".")):
        return False
    return "/" in s or s.endswith((".json", ".jsonapi"))


def analyse(files, cfg=None):
    """files: {name: text}. Returns routes {"METHOD path"}, flag-like names, word hits per file."""
    routes, flags, hits = set(), set(), {}
    cfg = cfg or {}
    call_rx = re.compile(cfg["call_regex"]) if cfg.get("call_regex") else None
    flag_rx = re.compile(cfg["flag_regex"]) if cfg.get("flag_regex") else None
    for name, t in files.items():
        if call_rx:
            routes.update(m.group(1).upper() + " " + norm_route(m.group(2)) for m in call_rx.finditer(t))
        if flag_rx:
            flags.update(m.group(1) for m in flag_rx.finditer(t))
        for m in itertools.islice(CALL.finditer(t), MOST_CALLS):
            q = QUOTED.match(t, m.end())
            p = norm_route(q.group(2)) if q else ""
            if is_route(p):
                routes.add(m.group(1).upper() + " " + p)
        for m in FLAG_CALL.finditer(t):
            flags.add(m.group(1))
        low = t.lower()
        hits[name] = {w: low.count(w) for w in WORDS if w in low}
    return routes, flags, hits


def stem(name):
    """AddContactPage-_61_iVoG.js -> AddContactPage (hashed suffix dropped) so chunks can be matched across builds."""
    base = name.rsplit("/", 1)[-1]
    base = re.sub(r"\.m?js$", "", base)
    return re.sub(r"[-.][A-Za-z0-9_\-]{8}$", "", base)


def hash_only(name, cfg):
    """True when the whole file name is a content hash (QgcDK6r8.js), as set by hash_name_regex in the config."""
    rx = (cfg or {}).get("hash_name_regex")
    return bool(rx and re.match(rx, name.rsplit("/", 1)[-1]))


def norm_code(t):
    """Drops what a bundler changes without a code change: file names, dependency lists, style names, short identifiers."""
    t = re.sub(r"__vite__mapDeps\(\[[^\[\]]*\]\)", "DEPS", t)
    t = re.sub(r"m\.f=\[[^\[\]]*\]", "DEPLIST", t)
    t = re.sub(r"[\w-]{8}\.(js|css)", r"F.\1", t)
    t = re.sub(r"_[\w-]{11,13}(?=`)", "CSSM", t)
    t = re.sub(r"\$[\w-]{10}(?=`)", "KEY", t)
    return re.sub(r"(?<![\w$.`-])[A-Za-z_$][\w$]?(?![\w$`-])", "v", t)


def code_pieces(files):
    out = {}
    for u, t in files.items():
        for p in re.split(r"[;{}]", norm_code(t)):
            p = p.strip()
            if len(p) > 12:
                out.setdefault(p, u)
    return out


def discover_and_fetch(getter, entry_url, html, cfg, log):
    asset_hosts = set(h.lower() for h in cfg.get("asset_hosts") or cfg["allowed_hosts"])
    start = []
    for m in SCRIPT_SRC.finditer(html):
        src = SCRIPT.fullmatch(m.group(1))
        if not src:
            continue
        u = urllib.parse.urljoin(entry_url, src.group(1))
        if (urllib.parse.urlsplit(u).hostname or "").lower() in asset_hosts:
            start.append(u)
    start = sorted(set(start))
    if not start:
        raise Stop("no script files on the asset hosts found in the entry page")
    ver = None
    for u in start:
        m = BUILD_VER.search(u)
        if m:
            ver = m.group(1)
            break
    if cfg.get("build_regex"):
        # one value per pattern, all must be there: a page without them is not a normal page
        parts = [re.search(rx, html) for rx in cfg["build_regex"]]
        if not all(parts):
            raise Stop("build_regex did not match the entry page")
        ver = "-".join(p.group(1) for p in parts)
    return ver, start


def fetch_build(getter, start, cfg, log, follow=True, have=None):
    asset_hosts = set(h.lower() for h in cfg.get("asset_hosts") or cfg["allowed_hosts"])
    cap = int(cfg.get("max_files", 900))
    files, queue, seen, failed = {}, list(start), set(start), []
    have, reused = have or {}, 0
    while queue:
        if len(files) >= cap:
            log.append("file cap %d reached; %d files left unfetched" % (cap, len(queue)))
            break
        u = queue.pop(0)
        if u in have and hash_only(u, cfg):
            status, body, ctype = 200, None, ""
            reused += 1
        else:
            status, body, ctype = getter.get(u)
            if looks_like_challenge(status, body):
                raise Stop("challenge page on %s - stopped, nothing retried" % u)
        if status != 200:
            failed.append("%s -> %s" % (u, status))
            if len(failed) > 25:
                raise Stop("more than 25 script files failed; stopped")
            continue
        t = have[u] if body is None else text(body)
        files[u] = t
        base = u
        for m in (JS_REF.finditer(t) if follow else ()):
            ref = m.group(1)
            # Follow only refs shaped like a sibling chunk ("./x.js") or a bundler dep list entry
            # ("assets/x.js" where the current file itself lives in /assets/). Anything else is usually a
            # module id inside a library, not a real file, and is not requested.
            if re.match(r"^\./[^/]+$", ref):
                v = urllib.parse.urljoin(base, ref)
            elif re.match(r"^[A-Za-z0-9_\-]+/[^/]+$", ref) and ("/" + ref.split("/", 1)[0] + "/") in base:
                first = "/" + ref.split("/", 1)[0] + "/"
                v = urllib.parse.urljoin(base[: base.rfind(first) + 1], ref)
            else:
                continue
            if (urllib.parse.urlsplit(v).hostname or "").lower() in asset_hosts and v not in seen:
                seen.add(v)
                queue.append(v)
    if reused:
        log.append("%d unchanged files reused from the last saved build" % reused)
    if failed:
        log.append("not fetched: " + "; ".join(failed[:15]))
    return files


def save_build(bdir, files, meta):
    os.makedirs(os.path.join(bdir, "files"), exist_ok=True)
    index = {}
    for u, t in files.items():
        fn = hashlib.sha1(u.encode()).hexdigest()[:12] + "_" + re.sub(r"[^A-Za-z0-9_.\-]", "_", u.rsplit("/", 1)[-1])[:80]
        with open(os.path.join(bdir, "files", fn), "w", encoding="utf-8", newline="") as f:
            f.write(t)
        index[u] = fn
    meta["index"] = index
    with open(os.path.join(bdir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)


def load_build(bdir):
    with open(os.path.join(bdir, "manifest.json"), encoding="utf-8") as f:
        meta = json.load(f)
    files = {}
    for u, fn in meta["index"].items():
        with open(os.path.join(bdir, "files", fn), encoding="utf-8") as f:
            files[u] = f.read()
    return meta, files


def route_rx(path):
    return re.compile(r"\$\{[^}]*\}".join(re.escape(p) for p in path.split("{}")))


def context(t, needle, width=170):
    i = t.find(needle)
    if i < 0:
        return ""
    return t[max(0, i - width): i + len(needle) + width].replace("\n", " ").replace("|", "\\|")


def diff_report(target, entry, old_meta, old_files, new_meta, new_files, flag_diffs, log, cfg=None):
    ro, fo, _ = analyse(old_files, cfg)
    rn, fn, hn = analyse(new_files, cfg)
    so = {stem(u): u for u in old_files}
    sn = {stem(u): u for u in new_files}
    pieces = None
    if any(hash_only(u, cfg) for u in new_files):
        # every rebuilt file gets a new name, so names cannot be paired: leave out files whose normalised text exists in both
        po, pn = code_pieces(old_files), code_pieces(new_files)
        pieces = ([(p, pn[p]) for p in pn if p not in po], [(p, po[p]) for p in po if p not in pn])
        to, tn = {norm_code(t) for t in old_files.values()}, {norm_code(t) for t in new_files.values()}
        so = {k: u for k, u in so.items() if norm_code(old_files[u]) not in tn}
        sn = {k: u for k, u in sn.items() if norm_code(new_files[u]) not in to}
    L = []
    L.append("# Build diff - %s" % target)
    L.append("")
    L.append("- Entry page: %s" % entry)
    L.append("- Old build: %s (%d files, saved %s)" % (old_meta["build"], len(old_files), old_meta["fetched"]))
    L.append("- New build: %s (%d files, saved %s)" % (new_meta["build"], len(new_files), new_meta["fetched"]))
    L.append("- Made by Shrike from public script files. Nothing here is tested; every line is a lead to check on OWN accounts.")
    L.append("")
    add_r, rem_r = sorted(rn - ro), sorted(ro - rn)
    L.append("## 1. API calls added (%d)" % len(add_r))
    for r in add_r:
        path = r.split(" ", 1)[1]
        rx = route_rx(path)
        src = next((u for u, t in new_files.items() if rx.search(t)), "")
        L.append("- `%s`  (in %s)" % (r, src.rsplit("/", 1)[-1]))
    L.append("")
    L.append("## 2. API calls removed (%d)" % len(rem_r))
    L += ["- `%s`" % r for r in rem_r]
    L.append("")
    add_f, rem_f = sorted(fn - fo), sorted(fo - fn)
    L.append("## 3. Flag-like names in code: added %d, removed %d" % (len(add_f), len(rem_f)))
    L += ["- added `%s`" % x for x in add_f] + ["- removed `%s`" % x for x in rem_f]
    L.append("")
    L.append("## 4. Public flag lists")
    if not flag_diffs:
        L.append("- none configured or unchanged")
    for url, (a, r, changed) in flag_diffs.items():
        L.append("- %s: added %d, removed %d, value changed %d" % (url, len(a), len(r), len(changed)))
        L += ["  - added `%s`" % x for x in a] + ["  - removed `%s`" % x for x in r] + ["  - changed `%s`" % x for x in changed]
    L.append("")
    new_chunks = sorted(set(sn) - set(so))
    gone_chunks = sorted(set(so) - set(sn))
    L.append("## 5. New script files (%d) and removed (%d)" % (len(new_chunks), len(gone_chunks)))
    for s in new_chunks:
        u = sn[s]
        words = ", ".join("%s x%d" % kv for kv in sorted(hn.get(u, {}).items(), key=lambda kv: -kv[1])[:6])
        L.append("- NEW `%s` (%d bytes)%s" % (u.rsplit("/", 1)[-1], len(new_files[u]), ("  words: " + words) if words else ""))
    L += ["- removed `%s`" % so[s].rsplit("/", 1)[-1] for s in gone_chunks]
    L.append("")
    changed = []
    for s in sorted(set(sn) & set(so)):
        a, b = old_files[so[s]], new_files[sn[s]]
        if a != b:
            changed.append((abs(len(b) - len(a)), s, len(a), len(b)))
    changed.sort(reverse=True)
    L.append("## 6. Files whose content changed (%d), largest size change first" % len(changed))
    for d, s, la, lb in changed[:40]:
        L.append("- `%s`: %d -> %d bytes" % (s, la, lb))
    L.append("")
    if pieces is not None:
        for title, part in (("added", pieces[0]), ("removed", pieces[1])):
            L.append("## 6b. Code pieces %s (%d), short names replaced by v" % (title, len(part)))
            L += ["- (%s) `%s`" % (u.rsplit("/", 1)[-1], p[:300].replace("\n", " ")) for p, u in part[:120]]
            L.append("")
    L.append("## 7. Context for each added call")
    for r in add_r[:60]:
        path = r.split(" ", 1)[1]
        rx = route_rx(path)
        for u, t in new_files.items():
            m = rx.search(t)
            if m:
                c = t[max(0, m.start() - 170): m.end() + 170].replace("\n", " ").replace("|", "\\|")
                L.append("- `%s`: ...%s..." % (r, c))
                break
    L.append("")
    L.append("## 8. Run notes")
    L += ["- " + x for x in log] or ["- none"]
    L.append("")
    L.append("## 9. What to do with this")
    L.append("- For each added call: control on the owner first, then the other account; compare a made-up path to tell a routing 404 from a controller 404.")
    L.append("- A feature present in code but switched off goes on the go-live list in the target file.")
    L.append("- Grep the target file before testing: the call may already be closed.")
    return "\n".join(L) + "\n"


def flatten(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                out.update(flatten(v, prefix + str(k) + "."))
            else:
                out[prefix + str(k)] = v
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, dict) and ("name" in v or "key" in v):
                out[prefix + str(v.get("name") or v.get("key"))] = v.get("enabled", v.get("value", True))
            elif isinstance(v, str):
                out[prefix + v] = True
    return out


def check_flags(getter, cfg, tdir, log):
    diffs = {}
    for url in cfg.get("flag_urls") or []:
        status, body, _ = getter.get(url)
        if status != 200:
            log.append("flag list %s -> %s (skipped)" % (url, status))
            continue
        try:
            cur = flatten(json.loads(text(body)))
        except ValueError:
            log.append("flag list %s is not JSON (skipped)" % url)
            continue
        fn = os.path.join(tdir, "flags_" + hashlib.sha1(url.encode()).hexdigest()[:10] + ".json")
        old = None
        if os.path.exists(fn):
            with open(fn, encoding="utf-8") as f:
                old = json.load(f)
        with open(fn, "w", encoding="utf-8") as f:
            json.dump(cur, f, indent=1, sort_keys=True)
        if old is not None:
            a = sorted(set(cur) - set(old))
            r = sorted(set(old) - set(cur))
            ch = sorted("%s: %s -> %s" % (k, old[k], cur[k]) for k in set(cur) & set(old) if cur[k] != old[k])
            if a or r or ch:
                diffs[url] = (a, r, ch)
    return diffs


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8", newline="") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _place(tdir, prev):
    """Where a saved build lies. Only the folder name counts, so the data can be moved."""
    return os.path.join(tdir, re.split(r"[\\/]", (prev or {}).get("dir") or "")[-1] or "none")


def _has(tdir, prev):
    return bool(prev) and os.path.isfile(os.path.join(_place(tdir, prev), "manifest.json"))


def run_target(target, cfg, force=False, getter=None, now=None, stop=None):
    """One look at one target. Returns (lines for the user, report file names)."""
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    stamp = now.strftime("%Y-%m-%d_%H%M")
    getter = getter or Net(cfg, stop)
    tdir = os.path.join(FOLDER, target)
    os.makedirs(tdir, exist_ok=True)
    state_file = os.path.join(tdir, "state.json")
    state, out, log, reports = _read(state_file), [], [], []

    def report(name, text):
        _write(os.path.join(REPORTS, name), text)
        reports.append(name)
    try:
        flag_diffs = check_flags(getter, cfg, tdir, log)
    except (Stop, OSError) as e:
        flag_diffs = {}
        log.append("flag list: %s" % e)
    for entry in cfg["entries"]:
        key = hashlib.sha1(entry.encode()).hexdigest()[:10]
        try:
            status, body, _ = getter.get(entry)
            if looks_like_challenge(status, body):
                raise Stop("the page shows a robot check")
            if status != 200:
                raise Stop("the page answered %s" % status)
            ver, start = discover_and_fetch(getter, entry, text(body), cfg, log)
            prev, files = state.get(key), None
            hashed = any(re.search(r"[-.][A-Za-z0-9_\-]{8,}\.m?js$", u.rsplit("/", 1)[-1]) or hash_only(u, cfg) for u in start)
            if ver:
                build_id = ver
            elif hashed:              # the file names carry a content hash: the set of names is the build
                build_id = "names-" + hashlib.sha1("\n".join(start).encode()).hexdigest()[:12]
            else:                     # no version anywhere: the few scripts of the page are fetched and their content is the build
                files = fetch_build(getter, start, cfg, log, follow=False)
                if not files:
                    raise Stop("none of the page's scripts could be fetched")
                h = hashlib.sha1()
                for u in sorted(files):
                    h.update(files[u].encode("utf-8", "replace"))
                build_id = "content-" + h.hexdigest()[:12]
            if prev and prev["build"] == build_id and not force:
                out.append("%s: no new code" % entry)
                continue
            shared = next((v for v in state.values() if v["build"] == build_id), None)
            if shared and ver and not force:
                state[key] = dict(shared)
                out.append("%s: the same build as another page" % entry)
                continue
            old = load_build(_place(tdir, prev)) if _has(tdir, prev) else None
            if files is None:
                files = fetch_build(getter, start, cfg, log, have=old[1] if old and cfg.get("hash_name_regex") else {})
            bdir = re.sub(r"[^A-Za-z0-9_.\-]", "_", build_id)[:80] + "_" + stamp
            meta = {"build": build_id, "entry": entry, "fetched": now.strftime("%Y-%m-%d %H:%M UTC"), "requests": getter.sent}
            save_build(os.path.join(tdir, bdir), files, meta)
            if old:
                host = re.sub(r"[^A-Za-z0-9.\-]", "_", urllib.parse.urlsplit(entry).hostname or key)
                report("BUILD_DIFF_%s_%s_%s.md" % (target, host, stamp), diff_report(target, entry, old[0], old[1], meta, files, flag_diffs, log, cfg))
                out.append("%s: NEW CODE, %d file%s" % (entry, len(files), "" if len(files) == 1 else "s"))
            else:
                out.append("%s: first copy saved, %d file%s. The next build is compared with it" % (entry, len(files), "" if len(files) == 1 else "s"))
            state[key] = {"build": build_id, "dir": bdir, "entry": entry}
        except Stop as e:
            out.append("%s: stopped, %s" % (entry, e))
        except OSError as e:
            out.append("%s: no answer (%s)" % (entry, e))
    if flag_diffs and not reports:
        lines = ["# The public flag list changed: %s (%s UTC)" % (target, now.strftime("%Y-%m-%d %H:%M")), ""]
        for url, (a, r, ch) in flag_diffs.items():
            lines += ["## " + url] + ["- added `%s`" % x for x in a] + ["- removed `%s`" % x for x in r] + ["- changed `%s`" % x for x in ch]
        report("BUILD_DIFF_%s_%s_flags.md" % (target, stamp), "\n".join(lines) + "\n")
        out.append("the public flag list changed")
    _write(state_file, json.dumps(state, indent=1))
    with open(os.path.join(tdir, "watch.log"), "a", encoding="utf-8") as f:
        f.write("%s  requests=%d  %s\n" % (now.strftime("%Y-%m-%d %H:%M UTC"), getter.sent, " | ".join(out + log)))
    return out + log, reports


# ---- the list of watched targets ------------------------------------------------------------
def targets():
    return {k: v for k, v in _read(SETTINGS).items() if NAME.fullmatch(k) and isinstance(v, dict) and v.get("entries") and v.get("allowed_hosts")}


def _save(all_targets):
    _write(SETTINGS, json.dumps(all_targets, indent=1, ensure_ascii=False))


def add(gate, default_marker, pages, script_hosts, hours=2):
    """Watches pages of the chosen program. The pages must be in scope, and the program's rules confirmed."""
    active = gate.d.get("active")
    if not active or not gate.d["rules_read"]:
        raise ValueError("Choose the program under Scope and rules, and confirm its rules, first.")
    entries = []
    for p in pages:
        u = urllib.parse.urlsplit(p if "://" in p else "https://" + p)
        if u.scheme not in ("http", "https") or not u.hostname or not gate.in_scope(u.hostname, u.path or "/"):
            raise ValueError("%s is not in the program's scope." % p[:120])
        entries.append(urllib.parse.urlunsplit((u.scheme, u.netloc.rsplit("@", 1)[-1], u.path or "/", u.query, "")))
    hosts = [h.strip().lower() for h in script_hosts if h.strip()]
    for h in hosts:
        if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", h) or gate.excluded(h):
            raise ValueError("%s is not a host that can be used here." % h[:120])
    if not entries or len(entries) > 20:
        raise ValueError("Write between 1 and 20 pages.")
    marker = gate.marker or default_marker
    own = marker_header(marker)
    header = {own[0]: own[1]} if own else {"User-Agent": UA + " " + marker} if marker else {}
    name = re.sub(r"[^a-z0-9]+", "-", active["name"].lower()).strip("-")[:50] or "target"
    pages_hosts = sorted({urllib.parse.urlsplit(e).hostname for e in entries})
    have = _read(SETTINGS)
    have[name] = dict(have.get(name) or {}, enabled=True, program="%s:%s" % (active["platform"], active["pid"]), title=active["name"], header=header,
                      rate_per_s=min(gate.rate(), 2), entries=entries, allowed_hosts=sorted(set(pages_hosts) | set(hosts)),
                      asset_hosts=sorted(set(pages_hosts) | set(hosts)), hours=min(max(float(hours or 2), 1), 168))
    _save(have)
    return name


def switch(name, on):
    have = _read(SETTINGS)
    if name not in have:
        raise ValueError("That target is not watched.")
    have[name]["enabled"] = bool(on)
    _save(have)


def view():
    out = []
    for k, v in sorted(targets().items()):
        last = _read(os.path.join(FOLDER, k, "last.json"))
        out.append({"name": k, "title": v.get("title") or k, "enabled": v.get("enabled") is True, "pages": v["entries"], "hosts": v["allowed_hosts"],
                    "hours": v.get("hours", 2), "last": last.get("at") or 0, "said": last.get("said") or []})
    return out


def _paused():
    """Programs whose traffic is paused in any session. The watcher holds still for them too."""
    out = set()
    for folder in [SHARED] + [instances.folder(n) for n in instances.names()]:
        d = _read(os.path.join(folder, "scope.json"))
        if d.get("paused") and d.get("active"):
            out.add("%s:%s" % (d["active"].get("platform"), d["active"].get("pid")))
    return out


_one = threading.Lock()


def rounds(only=None, tell=None, stop=None):
    """Looks at the targets that are due, or at one that was asked for. Returns what was seen, or None if a look is already going on."""
    if not _one.acquire(blocking=False):
        return None
    seen = {}
    try:
        if not instances.hold(LOCK):
            return None
        for name, cfg in targets().items():
            last = os.path.join(FOLDER, name, "last.json")
            if only is not None and name != only or only is None and (cfg.get("enabled") is not True or time.time() - (_read(last).get("at") or 0) < float(cfg.get("hours", 2)) * 3600 - 60):
                continue
            quiet = lambda: bool(stop and stop()) or cfg.get("program") in _paused()
            if quiet():
                said, reports = ["Not looked at, because traffic to the program is paused."], []
            else:
                try:
                    said, reports = run_target(name, cfg, stop=quiet)
                except Exception as e:
                    said, reports = ["The look was interrupted: %s: %s" % (type(e).__name__, e)], []
            _write(last, json.dumps({"at": time.time(), "said": said[:30], "reports": reports}))
            seen[name] = said
            if reports and tell:
                tell("New code: %s" % (cfg.get("title") or name), "\n".join(re.sub(r"^https?://", "", x) for x in said if "NEW CODE" in x or "flag list" in x)[:900])
    finally:
        instances.release(LOCK)
        _one.release()
    return seen
