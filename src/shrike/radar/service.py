"""Radar plumbing shared by the command line and the app: settings, notifications, one full round."""
import configparser
import json
import os
import tempfile
import threading
import time
import ssl
import urllib.error
import urllib.request

from .. import instances, keystore
from .core import NEW, REOPENED, export_scope, run_cycle, run_scopes
from .sources import UA, BugcrowdNew, DumpSource, HackerOneApi, Http, IntigritiApi, YesWeHackApi
from .store import Store

ROOT = instances.ROOT
SHARED = instances.SHARED          # the same for every session: radar, scope files, certificate, pace
DATA = instances.folder()          # this session's own files (the main session uses SHARED itself)
DB = os.path.join(SHARED, "radar.sqlite")
LOG = os.path.join(SHARED, "radar.log")
QUEUE = os.path.join(SHARED, "notis_ko.json")   # notices that could not be sent yet
ROUND = threading.Lock()  # one radar round at a time

# Temporary files stay next to Shrike. SQLite rewrites a database through the temp folder, which is often on another drive.
TMP = os.path.join(SHARED, "tmp")
os.makedirs(TMP, exist_ok=True)
for _k in ("TMP", "TEMP", "TMPDIR", "SQLITE_TMPDIR"):
    os.environ[_k] = TMP
tempfile.tempdir = TMP


def log(msg):
    line = "%s  %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line)
    os.makedirs(SHARED, exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


_told = set()


def load_config():
    cfg = configparser.ConfigParser(interpolation=None, strict=False)
    cfg.read_dict({"radar": {"interval_minutes": "5", "only_bounty": "yes", "refresh_per_cycle": "15",
                             "hackerone_refresh": "60", "reopen_quiet_days": "7", "bugcrowd_direct": "yes",
                             "platforms": "yeswehack, hackerone, bugcrowd, intigriti"},
                   "ntfy": {"server": "https://ntfy.sh", "topic": "", "topic_file": ""},
                   "hackerone": {"username": "", "token": ""}, "intigriti": {"token": ""},
                   "proxy": {"port": "9778", "user_agent_marker": "", "browser": "", "mask_logins": "yes", "keep_days": "0", "local_targets": "no"},
                   "app": {"own_window": "yes"}})
    cfg.read(os.path.join(ROOT, "config.ini"), encoding="utf-8-sig")
    for part, name in keystore.NAMES:
        kept = cfg.get(part, name, fallback="").strip()
        clear = keystore.reveal(kept)
        if kept and not clear and (part, name) not in _told:
            _told.add((part, name))
            log("error: the token under [%s] was encrypted for another Windows account. Write it again in config.ini." % part)
        cfg.set(part, name, clear)
    return cfg


def ntfy_topic(cfg):
    topic = cfg["ntfy"]["topic"].strip()
    path = cfg["ntfy"]["topic_file"].strip()
    if not topic and path and os.path.exists(path):
        with open(path, encoding="utf-8-sig") as f:
            topic = f.readline().strip()
    return topic.rstrip("/").split("/")[-1]  # accepts "ntfy.sh/name" too


def notify(cfg, title, message, click=None, urgent=False, priority=None):
    topic = ntfy_topic(cfg)
    if not topic:
        return False
    body = {"topic": topic, "title": title, "message": message, "priority": 5 if urgent else (priority or 3)}
    if click:
        body["click"] = click
    req = urllib.request.Request(cfg["ntfy"]["server"].rstrip("/") + "/", data=json.dumps(body).encode("utf-8"),
                                 headers={"User-Agent": UA, "Content-Type": "application/json"})
    _open(req).close()
    return True


def _open(req):
    """Opens the request. If Windows' own certificate store fails the check (an expired entry there is a known
    cause), tries once more against the certifi bundle. The certificate is still verified either way."""
    try:
        return urllib.request.urlopen(req, timeout=20)
    except urllib.error.URLError as e:
        if not isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
            raise
        try:
            import certifi
        except ImportError:
            raise e
        return urllib.request.urlopen(req, timeout=20, context=ssl.create_default_context(cafile=certifi.where()))


def sources(cfg, http, store):
    h1u = os.environ.get("H1_USERNAME") or cfg["hackerone"]["username"].strip()
    h1t = os.environ.get("H1_TOKEN") or cfg["hackerone"]["token"].strip()
    inti = os.environ.get("INTIGRITI_TOKEN") or cfg["intigriti"]["token"].strip()
    out = []
    for p in [x.strip().lower() for x in cfg["radar"]["platforms"].split(",") if x.strip()]:
        direct = None
        if p == "yeswehack":
            direct = YesWeHackApi(http)
        elif p == "bugcrowd" and cfg["radar"].getboolean("bugcrowd_direct"):
            direct = BugcrowdNew(http)
        elif p == "hackerone" and h1u and h1t:
            direct = HackerOneApi(http, h1u, h1t)
        elif p == "intigriti" and inti:
            direct = IntigritiApi(http, inti)
        out.append((p, direct, DumpSource(p, http, store)))
    # Bugcrowd is one request and HackerOne's API takes over a minute, so nobody has to wait for HackerOne.
    rank = {"bugcrowd": 0, "hackerone": 2}
    return sorted(out, key=lambda x: rank.get(x[0], 1))


def announce(cfg, store, events):
    """Logs, imports and sends notices for one platform's events right away, so a new program
    reaches the phone without waiting for the other platforms to be read."""
    shown = [e for e in events if e.bounty or not cfg["radar"].getboolean("only_bounty")]
    made = {}
    for e in shown:
        log(e.line())
        path = export_scope(store, e.platform, e.pid, os.path.join(SHARED, "scopes"))
        if path:
            log("  scope imported: " + path)
            if e.kind == NEW and e.bounty:
                try:
                    from . import kit
                    made[(e.platform, e.pid)] = "\n" + kit.summary(store.scope_rows(e.platform, e.pid))
                except Exception as x:
                    log("  error: the summary could not be made: %s" % x)
    news = [e for e in shown if e.kind == NEW and e.bounty]     # the only ones worth waking someone for
    rest = [e for e in shown if not (e.kind == NEW and e.bounty)]
    for e in news:
        send(cfg, "%s: %s" % (e.kind, e.name or e.pid), e.line() + made.get((e.platform, e.pid), ""), click=e.url or None, urgent=True)
    if len(rest) > 5:
        send(cfg, "%d scope events" % len(rest), "\n".join(e.line() for e in rest[:12]), priority=2)
    else:
        for e in rest:
            send(cfg, "%s: %s" % (e.kind, e.name or e.pid), e.line(), click=e.url or None,
                 priority=2 if e.kind == REOPENED or not e.bounty else 3)
    for e in news:
        if (e.platform, e.pid) in made:
            try:
                from . import kit
                log("  starter kit: " + kit.write(store, e))
            except Exception as x:      # the notice is already out; the kit is a bonus
                log("  error: the starter kit for %s could not be made: %s" % (e.name or e.pid, x))
    return shown


def _queue():
    try:
        with open(QUEUE, encoding="utf-8") as f:
            q = json.load(f)
        return [x for x in q if isinstance(x, dict) and x.get("title")] if isinstance(q, list) else []
    except (OSError, ValueError):
        return []


def _save_queue(q):
    if not q and not os.path.exists(QUEUE):
        return
    os.makedirs(SHARED, exist_ok=True)
    with open(QUEUE + ".tmp", "w", encoding="utf-8") as f:
        json.dump(q[-40:], f, ensure_ascii=False)
    os.replace(QUEUE + ".tmp", QUEUE)


def send(cfg, title, message, **k):
    """notify, but a notice that cannot get out is kept and tried again next round."""
    try:
        notify(cfg, title, message, **k)
    except Exception as e:
        log("error: the notice was not sent, trying again next round: %s" % e)
        _save_queue(_queue() + [dict(k, title=title, message=message, at=time.time())])


def flush(cfg):
    q = _queue()
    left = [x for x in q if time.time() - (x.get("at") or 0) < 2 * 86400]
    while left:
        x = left[0]
        try:
            notify(cfg, x["title"], x["message"] + "\n(delayed notice)", click=x.get("click"), urgent=bool(x.get("urgent")),
                   priority=x.get("priority"))
        except Exception:
            break
        left.pop(0)
    if left != q:
        _save_queue(left)


def cycle(cfg, store, http):
    shown = []
    flush(cfg)
    days = cfg["radar"].getfloat("reopen_quiet_days")
    for plat, direct, dump in sources(cfg, http, store):
        status = {"source": None, "ok": False, "ts": time.time(), "error": ""}
        refresh = cfg["radar"].getint("hackerone_refresh" if plat == "hackerone" else "refresh_per_cycle")
        got = False
        # Each step is announced at once. A failing platform API never costs the round: the public list takes over.
        steps = [(src, run_cycle, {"refresh": refresh, "reopen_days": days}) for src in (direct, dump) if src]
        for src, run, args in steps:
            if got and src is dump:
                if plat == "yeswehack":
                    break                       # its API gives everything
                if not getattr(direct, "partial", False):
                    run, args = run_scopes, {}  # the API knows which programs exist; the list adds scope rows sooner
            try:
                events = run(store, src, log=log, **args)
                if not got:
                    status.update(source=src.kind, ok=True)
                got = True
            except Exception as e:
                store.db.rollback()
                status["error"] = "%s: %s" % (src.kind, e)
                log("error [%s via %s]: %s%s" % (plat, src.kind, e,
                                               " - trying the public list" if src is direct else ""))
                continue
            shown += announce(cfg, store, events)
        store.set_meta("status:" + plat, json.dumps(status))
        store.commit()
    return shown
