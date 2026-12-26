"""Several Shrike sessions side by side. Each session has its own scope, history, accounts, test browsers and ports.

The main session keeps using data\\ and the ports in config.ini. Every other session lives in
data\\instances\\<name>\\ and gets a number (1-9) the first time it starts; its ports are the main ones plus ten
times that number, and they stay the same from then on. The radar, the program list, the proxy certificate and
the request pace are shared by all of them."""
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.request

from . import access, paths

ROOT = paths.home()                 # settings, data, reports, wordlists: never inside the package
SHARED = os.path.join(ROOT, "data")
FOLDER = os.path.join(SHARED, "instances")
MAX_SLOT = 9
APP_PORT = paths.APP_PORT
NAME = re.compile(r"^[A-Za-z0-9ÅÄÖåäö][A-Za-z0-9ÅÄÖåäö _-]{0,29}$")
RESERVED = re.compile(r"^(con|prn|aux|nul|com\d|lpt\d|huvud|main)$", re.I)


def clean(name):
    name = re.sub(r"\s+", " ", str(name or "")).strip()
    if not NAME.match(name) or RESERVED.match(name):
        raise ValueError("A session name may have letters, digits, spaces, - and _ (at most 30 characters).")
    return name


def current():
    """The name of this process's session, '' for the main one."""
    n = os.environ.get("SHRIKE_INSTANCE", "").strip()
    return clean(n) if n else ""


def folder(name=None):
    name = current() if name is None else name
    return os.path.join(FOLDER, name) if name else SHARED


class _Lock:
    """A short lock between processes, so two sessions starting together cannot get the same number."""
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        self.db.execute("BEGIN IMMEDIATE")
        return self

    def __exit__(self, *a):
        self.db.execute("ROLLBACK")
        self.db.close()


def _read_slot(name):
    try:
        with open(os.path.join(FOLDER, name, "instance.json"), encoding="utf-8") as f:
            n = int(json.load(f).get("slot"))
        return n if 1 <= n <= MAX_SLOT else 0
    except (OSError, ValueError, TypeError, AttributeError):
        return 0


def names():
    try:
        return sorted((d for d in os.listdir(FOLDER) if os.path.isdir(os.path.join(FOLDER, d)) and NAME.match(d)), key=str.lower)
    except OSError:
        return []


def slot(name=None, create=True):
    """The session's number; 0 is the main session."""
    name = current() if name is None else name
    if not name:
        return 0
    got = _read_slot(name)
    if got or not create:
        return got
    with _Lock(os.path.join(SHARED, "instances.lock")):
        got = _read_slot(name)
        if got:
            return got
        used = {_read_slot(n) for n in names()}
        free = next((i for i in range(1, MAX_SLOT + 1) if i not in used), 0)
        if not free:
            raise ValueError("At most %d extra sessions. Remove a folder in data\\instances to make room." % MAX_SLOT)
        os.makedirs(os.path.join(FOLDER, name), exist_ok=True)
        with open(os.path.join(FOLDER, name, "instance.json"), "w", encoding="utf-8") as f:
            json.dump({"slot": free, "created": time.time()}, f)
        return free


def port(base, name=None):
    return int(base) + 10 * slot(name)


def _ask(p, timeout=0.6):
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(urllib.request.Request("http://127.0.0.1:%d/api/status" % p, headers={"X-Shrike-Key": access.tool_key()}), timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


def running(name):
    return bool(_ask(APP_PORT + 10 * slot(name), timeout=2))


def overview(me_port=APP_PORT):
    """Every session with its port, and what it is doing if it is running."""
    out = []
    for n in [""] + names():
        s = slot(n, create=False)
        if n and not s:
            continue
        p = APP_PORT + 10 * s
        mine = n == current()
        st = None if mine else _ask(p)
        out.append({"name": n, "port": p, "url": "http://127.0.0.1:%d/" % p, "me": mine, "running": mine or bool(st),
                    "program": (st or {}).get("scope", ""), "paused": bool((st or {}).get("paused"))})
    return out


def _python():
    exe = sys.executable
    if os.name == "nt" and os.path.basename(exe).lower() == "python.exe":
        alt = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.isfile(alt):
            return alt
    return exe


def prepare(name, scope=None, accounts=None):
    """Makes the session's folder. scope and accounts are copied from the session that asks, if given.
    The rules box is never copied: each session confirms the program's rules for itself. A pause comes along, or a new
    session would be a way around it."""
    name = clean(name)
    slot(name)
    where = os.path.join(FOLDER, name)
    target = os.path.join(where, "scope.json")
    if scope and not os.path.exists(target):
        with open(target, "w", encoding="utf-8") as f:
            json.dump(dict(scope, rules_read=False, rules_by=None, ai_log=[], ai_ask=[], paused=bool(scope.get("paused"))), f, indent=2, ensure_ascii=False)
    if accounts:
        from .ab.accounts import Accounts
        from .proxy.history import History
        h = History(os.path.join(where, "history.sqlite"))
        try:
            acc = Accounts(h)
            if not acc.all():
                for a in accounts:
                    i = acc.save(0, a["name"], a["headers"], a["control"], a.get("program") or None, a.get("hosts") or None)
                    acc.set_refresh(i, a.get("refresh_target"), a.get("refresh_raw"), a.get("token_regex"), a.get("token_header"))
        finally:
            h.close()
    return name


def start(name):
    """Starts a session as a program of its own. Returns its address."""
    n = clean(name) if name else ""
    p = APP_PORT + 10 * slot(n)
    args = [_python(), "-m", "shrike"] + (["--session", n] if n else [])
    env = paths.child_env()
    env.pop("SHRIKE_INSTANCE", None)
    flags = 0
    if os.name == "nt":
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen(args, cwd=ROOT, env=env, close_fds=True, creationflags=flags,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return "http://127.0.0.1:%d/" % p


def free_bytes(path=SHARED):
    os.makedirs(path, exist_ok=True)
    return shutil.disk_usage(path).free


_held = {}


def hold(path):
    """True if this process has (or just got) the lock on a file. The system lets go of it when the process ends,
    so if the session that ran the radar is closed, another one takes over."""
    if path in _held:
        return True
    os.makedirs(os.path.dirname(path), exist_ok=True)
    f = open(path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return False
    _held[path] = f
    return True


def release(path):
    f = _held.pop(path, None)
    if f:
        f.close()


def adopt(name, source):
    """Brings in an old copy of Shrike as a session: its history (accounts, workspace and Repeater are in there),
    scope, rules and settings. The old copy is only read. Browser profiles are left, so you log in again."""
    name, source = clean(name), os.path.abspath(str(source or "").strip().strip('"'))
    data = source if os.path.isfile(os.path.join(source, "history.sqlite")) else os.path.join(source, "data")
    db = os.path.join(data, "history.sqlite")
    if not os.path.isfile(db):
        raise ValueError("There is no history.sqlite in %s. Enter the folder where the other copy is." % source)
    if os.path.normcase(data) == os.path.normcase(SHARED) or os.path.normcase(data).startswith(os.path.normcase(FOLDER)):
        raise ValueError("That folder is already a session here.")
    where = os.path.join(FOLDER, name)
    if os.path.exists(os.path.join(where, "history.sqlite")):
        raise ValueError("The session %s already has a history. Choose a new name." % name)
    if free_bytes() < os.path.getsize(db) * 1.2 + 200_000_000:
        raise ValueError("There is no room for a copy of the history (%d MB)." % (os.path.getsize(db) >> 20))
    slot(name)
    tmp = os.path.join(where, "history.sqlite.part")
    src = sqlite3.connect("file:%s?mode=ro" % db.replace("\\", "/").replace("?", "%3f").replace("#", "%23"), uri=True, timeout=30)
    dst = sqlite3.connect(tmp)
    try:
        src.backup(dst)          # in one go, so a copy that is running does not start it over
        ok = dst.execute("PRAGMA quick_check").fetchone()[0] == "ok"
    finally:
        dst.close()
        src.close()
    if not ok:
        os.remove(tmp)
        raise RuntimeError("The copy of the history could not be read, so nothing was brought in.")
    os.replace(tmp, os.path.join(where, "history.sqlite"))
    for f in ("rules.json", "domwatch.json", "surface_seen.json"):
        if os.path.isfile(os.path.join(data, f)):
            shutil.copy2(os.path.join(data, f), os.path.join(where, f))
    try:
        with open(os.path.join(data, "scope.json"), encoding="utf-8") as f:
            prepare(name, scope=json.load(f))
    except (OSError, ValueError):
        pass
    return name
