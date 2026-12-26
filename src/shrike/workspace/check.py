"""Ready to report? Goes through the requests you want to attach and says what is missing, before a triager does."""
import bisect
import json
import time

from ..ab import who as labels
from ..scope.gate import marker_header
from ..proxy.history import OLD_WORDS
from . import export

SENT_BY_BROWSER = ("proxy", "proxy-edited", "proxy-rule", "proxy-resent")
NOT_SENT = ("proxy-original", "response-edited", "proxy-dropped", "proxy-blocked")
NOT_SENT += tuple(old for old, new in OLD_WORDS.items() if new in NOT_SENT)


def _has_marker(headers, marker):
    own = marker_header(marker)
    if own:
        return any(k.lower() == own[0].lower() and v == own[1] for k, v in headers)
    return any(k.lower() == "user-agent" and marker in v for k, v in headers)


def pace(db, gate, since, until):
    """Most requests in any one second to the program between two times: (count, when)."""
    per_host = gate.d.get("pace_per") == "host"
    times = {}
    for r in db.execute("SELECT ts, host, path FROM flows WHERE ts BETWEEN ? AND ? AND tool NOT IN (%s) ORDER BY ts" % ",".join("?" * len(NOT_SENT)),
                        (since, until) + NOT_SENT):
        if gate.in_scope(r["host"], r["path"]):
            times.setdefault(r["host"] if per_host else "", []).append(r["ts"])
    worst = (0, 0.0)
    for ts in times.values():
        for i, t in enumerate(ts):
            n = bisect.bisect_left(ts, t + 0.999) - i
            if n > worst[0]:
                worst = (n, t)
    return worst


def run(h, gate, numbers, default_marker=""):
    """Returns {rows: [{level: ok|warning|error, text, flows}], ready}."""
    rows = []
    add = lambda level, text, flows=(): rows.append({"level": level, "text": text, "flows": list(flows)[:40]})
    flows = {n: h.get(n) for n in numbers[:100]}
    gone = [n for n, f in flows.items() if not f]
    have = [f for f in flows.values() if f]
    if gone:
        add("error", "Not in the history.", gone)
    if not have:
        add("error", "No requests to check.")
        return {"rows": rows, "ready": False}

    out = [f["id"] for f in have if gate.defined() and not gate.in_scope(f["host"], f["path"])]
    add(*(("error", "Outside the scope of the chosen program.", out) if out else ("ok", "All requests are in scope.")) if gate.defined()
        else ("warning", "No program is chosen, so the scope could not be checked."))

    marker = gate.marker or default_marker
    if marker:
        bare = [f["id"] for f in have if not _has_marker(f["req_headers"], marker)]
        add("error" if bare else "ok", "Missing the program's marker (%s). Say so openly in the report." % marker if bare else "All requests carry the marker.", bare)
    else:
        add("warning", "No marker is set. Check that the program does not ask for one.")

    lost = [f["id"] for f in have if f["status"] is None]
    if lost:
        add("warning", "Got no response.", lost)
    hidden = [f["id"] for f in have if f["masked"]]
    if hidden:
        add("warning", "Passwords or card details were masked when the request was saved. That is right, but say in the report what the field was.", hidden)
    short = [f["id"] for f in have if f["resp_body"].get("skipped") or f["resp_body"]["cut"] or f["req_body"]["cut"]]
    if short:
        add("warning", "The content is too large to include in full. Check that the important part is in the evidence file.", short)
    edited = [f["id"] for f in have if f["tool"] in NOT_SENT]
    if edited:
        add("error", "These did not reach the target (an original before a change, blocked, dropped, or a changed response).", edited)

    unknown = [f["id"] for f in have if not f["who"] or f["who"].endswith("?")]
    add("warning" if unknown else "ok", "It is unclear which account sent these. Fill in Sent by on the request under Proxy." if unknown else "The sender is known for all requests.", unknown)
    who = {f["who"] for f in have if f["who"]}
    add("ok" if len(who) >= 2 else "warning", "Both the attack and a comparison are included (%s)." % ", ".join(sorted("no login" if w == labels.NONE else w for w in who)) if len(who) >= 2 else
        "Only one sender. Add a comparison: the same request from the owner, from another account, or without a login.")

    first, last = min(f["ts"] for f in have), max(f["ts"] for f in have)
    n, at = pace(h.db, gate, first - 3600, last + 3600) if gate.defined() else (0, 0)
    if n:
        limit = float(gate.d["rate"])
        sure = min(f["id"] for f in have) >= int(h.meta("sent_time_from", "1") or 1)
        text = "At most %d requests in one second to the program. The limit is %g (%s UTC)." % (n, limit, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(at)))
        if n > max(1, limit) + 0.5:
            add("error" if sure else "warning", text + ("" if sure else " These requests are from an older version, where the time was when the browser asked and not when the request went out."))
        else:
            add("ok", text)

    m = export.masker(have)
    text = export.evidence_text("check", "", have, True, masker=m)
    left = m.left(text)
    add("error" if left else "ok", "Some keys are still readable after masking: %s." % ", ".join(sorted({k for k, _ in left})) if left else
        "No known key formats are readable after masking (%d secrets masked). Still read through the file before you attach it." % len(m._labels))
    return {"rows": rows, "ready": not any(r["level"] == "error" for r in rows)}
