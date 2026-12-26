"""Session renewal for saved accounts: replay the account's renewal request, take the new cookies (Set-Cookie)
and optionally a token (by regex), and put them on the account. The request goes through the same scope,
pace and marker as everything else. Prefer a refresh-token or session-refresh request over a login: a login
request with a password is stored in the account, in Shrike's database, for as long as you keep it."""
import re

from ..repeater import sender


def _cookie_pairs(value):
    out = []
    for part in (value or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.append([k.strip(), v.strip()])
    return out


def _new_cookies(resp_headers):
    got = {}
    for k, v in resp_headers or []:
        if k.lower() != "set-cookie":
            continue
        first, _, attrs = v.partition(";")
        if "=" not in first:
            continue
        name, val = first.split("=", 1)
        low = attrs.lower()
        if not val.strip() or "max-age=0" in low.replace(" ", "") or "expires=thu, 01 jan 1970" in low:
            continue                                       # a deletion, not a new session
        got[name.strip()] = val.strip()
    return got


def apply(headers, resp_headers, body_text, token_regex="", token_header=""):
    """Returns (new headers, list of what changed)."""
    headers = [list(h) for h in headers]
    changed = []
    cookies = _new_cookies(resp_headers)
    if cookies:
        idx = next((i for i, (k, _) in enumerate(headers) if k.lower() == "cookie"), None)
        pairs = _cookie_pairs(headers[idx][1]) if idx is not None else []
        for name, val in cookies.items():
            for p in pairs:
                if p[0] == name:
                    if p[1] != val:
                        p[1] = val
                        changed.append("cookie " + name)
                    break
            else:
                pairs.append([name, val])
                changed.append("new cookie " + name)
        value = "; ".join("%s=%s" % (k, v) for k, v in pairs)
        if idx is None:
            headers.append(["Cookie", value])
        else:
            headers[idx][1] = value
    if token_regex and token_header:
        m = re.search(token_regex, body_text or "")
        if m:
            token = m.group(1) if m.groups() else m.group(0)
            name, _, tpl = token_header.partition(":")
            value = tpl.strip().replace("{token}", token)
            for h in headers:
                if h[0].lower() == name.strip().lower():
                    if h[1] != value:
                        h[1] = value
                        changed.append(name.strip())
                    break
            else:
                headers.append([name.strip(), value])
                changed.append(name.strip())
    return headers, changed


def refresh(accounts, account, gate, history, marker=""):
    """Replays the account's renewal request. Returns (ok, message)."""
    if not account.get("refresh_raw") or not account.get("refresh_target"):
        return False, "%s has no renewal request." % account["name"]
    try:
        fid = sender.send(account["refresh_target"], account["refresh_raw"], gate, history, marker, tool="session", who=account["name"])
    except sender.Blocked as e:
        return False, "The renewal was stopped: %s" % e
    f = history.get(fid)
    if f["status"] is None or f["status"] >= 400:
        return False, "The renewal request for %s returned %s (request %d)." % (account["name"], f["status"] or f["error"] or "no response", fid)
    headers, changed = apply(account["headers"], f["resp_headers"], f["resp_body"]["text"], account.get("token_regex", ""),
                             account.get("token_header", ""))
    if not changed:
        return False, "The renewal request for %s gave no new cookie or token (request %d)." % (account["name"], fid)
    accounts.set_headers(account["id"], headers)
    return True, "%s renewed: %s (request %d)." % (account["name"], ", ".join(changed), fid)
