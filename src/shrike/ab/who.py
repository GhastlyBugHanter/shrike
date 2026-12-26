"""Which test account sent a request, worked out from its login headers and the accounts saved in Shrike.

"A"  = the request carries account A's token, or a session cookie of A's.
"A?" = only some other cookie matches A (it could be a leftover from before a log-out), so check it by hand.
"no login" = no cookie, token or other login header at all.  "" = a login Shrike does not recognise."""
import json
import re

from .accounts import SESSION_NAME

NONE = "no login"
STRONG = re.compile(r"sess|auth|token|jwt|sid$|^sid|login|remember|identity|access|refresh|ldso|bearer|account", re.I)
NOT_LOGIN = re.compile(r"csrf|xsrf", re.I)


def _cookies(value):
    out = {}
    for part in (value or "").split(";"):
        k, eq, v = part.partition("=")
        if eq and len(v.strip()) >= 8:
            out[k.strip()] = v.strip()
    return out


def _login(headers):
    """({header name: value} without cookies, {cookie: value})"""
    plain, cookies = {}, {}
    for k, v in headers or []:
        low = str(k).lower()
        if low == "cookie":
            cookies.update(_cookies(v))
        elif SESSION_NAME.search(low) and not NOT_LOGIN.search(low):
            plain[low] = v
    return plain, cookies


def accounts(db):
    try:
        return [(r["name"], json.loads(r["headers"] or "[]")) for r in db.execute("SELECT name, headers FROM accounts ORDER BY id")]
    except Exception:            # no accounts table yet
        return []


def match(headers, known):
    plain, cookies = _login(headers)
    if not plain and not cookies and not any(str(k).lower() == "cookie" for k, _ in headers or []):
        return NONE
    logins = [(name,) + _login(h) for name, h in known]

    def own(name, k, v, i):                     # a value two accounts share proves nothing
        return not any(x[i].get(k) == v for x in logins if x[0] != name)
    for name, p, c in logins:                   # a token in a header outranks any cookie left from another login
        if any(plain.get(k) == v and own(name, k, v, 1) for k, v in p.items()):
            return name
    sure, weak = [], []
    for name, p, c in logins:
        hits = [k for k, v in c.items() if cookies.get(k) == v and own(name, k, v, 2)]
        if hits:
            (sure if any(STRONG.search(k) for k in hits) else weak).append(name)
    if len(sure) == 1:
        return sure[0]
    return weak[0] + "?" if len(weak) == 1 and not sure else ""


def label(db, headers, profile=""):
    """profile: the test-browser window the request came through, known for certain from its own proxy port.
    A login that is provably another account's still wins; a window without any login is logged out."""
    got = match(headers, accounts(db))
    if not profile or got == NONE or (got and not got.endswith("?")):
        return got
    return profile
