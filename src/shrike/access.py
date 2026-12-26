"""Who may press what in Shrike.

Three keys, all random:
- the window key, new at every start, held by your own window in a cookie that pages cannot read. It opens everything.
- the assistant key, one per installation. It lets an MCP client use the tools, and nothing else: no answers to questions,
  no settings, no unmasked history.
- the chat key, new for every message to Shrike's own Assistant, dead when the answer is done. The only one that may ask
  for your approval in the chat, and whose tools have already been asked about there.

The keys lie in the user data folder, so a program that can read your files can still find them. See SECURITY.md."""
import hmac
import json
import os
import secrets
import threading
import time
import urllib.request

from . import paths

HOME_DATA = os.path.join(paths.home(), "data")
WINDOW, _once, _lock = [secrets.token_urlsafe(32)], {}, threading.Lock()
CHAT = [""]


def same(a, b):
    return bool(a) and bool(b) and hmac.compare_digest(str(a).encode("utf-8", "replace"), str(b).encode("utf-8", "replace"))


def _read(path):
    try:
        with open(path, encoding="ascii") as f:
            return f.read().strip()
    except (OSError, ValueError):
        return ""


def _write(path, key):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = "%s.%s.tmp" % (path, secrets.token_hex(4))
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as f:
        f.write(key)
    os.replace(tmp, path)


def window_file(session=""):
    return os.path.join(HOME_DATA, "instances", session, "window.key") if session else os.path.join(HOME_DATA, "window.key")


def publish(session=""):
    """Leaves the window key where a second start of Shrike, or another session, can ask for a new window."""
    _write(window_file(session), WINDOW[0])


def kept_key(name):
    """A random key that is made once and kept. If two sessions make it at the same moment, one of them wins for both."""
    path = os.path.join(HOME_DATA, name)
    for _ in range(3):
        key = _read(path)
        if len(key) >= 32:
            return key
        os.makedirs(HOME_DATA, exist_ok=True)
        if os.path.exists(path):                 # empty or damaged
            os.remove(path)
        try:
            with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as f:
                f.write(secrets.token_urlsafe(32))
        except FileExistsError:
            time.sleep(0.1)
    raise OSError("The key %s could not be made." % path)


def tool_key():
    return kept_key("assistant.key")


def once(seconds=120):
    """A code that opens one window, once."""
    code, now = secrets.token_urlsafe(24), time.time()
    with _lock:
        for c in [c for c, end in _once.items() if end < now]:
            del _once[c]
        _once[code] = now + seconds
    return code


def redeem(code):
    with _lock:
        return _once.pop(code, 0) > time.time()


def cookie_name(port):
    return "shrike_%d" % port          # cookies are shared by every port on this computer


def cookie(header, port):
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == cookie_name(port):
            return v
    return ""


def new_link(port, session=""):
    """The address of a new window to a Shrike that is already running. Raises OSError or ValueError if it cannot be had."""
    req = urllib.request.Request("http://127.0.0.1:%d/api/once" % port, data=b"{}", method="POST",
                                 headers={"X-Shrike": "1", "X-Shrike-Key": _read(window_file(session)), "Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as r:
        return "http://127.0.0.1:%d/open?code=%s" % (port, json.loads(r.read().decode("utf-8"))["code"])
