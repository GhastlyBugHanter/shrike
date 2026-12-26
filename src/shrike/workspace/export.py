"""Writes the handover and the evidence pack as plain text files. Session values never go into either."""
import os
import re
import time

from ..radar.service import DATA
from .masking import Masker


def _slug(text):
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-")[:50] or "program"


def _write(folder, name, text):
    path = os.path.join(DATA, folder)
    os.makedirs(path, exist_ok=True)
    full = os.path.join(path, name)
    with open(full, "w", encoding="utf-8", newline="\r\n") as f:
        f.write(text)
    return full


def handover_text(page, gate_view, account_names, history_count):
    L = []
    add = L.append
    add("HANDOVER: %s" % (page["name"] or "General"))
    add("Written %s by Shrike" % time.strftime("%Y-%m-%d %H:%M"))
    add("")
    active = gate_view.get("active")
    if active:
        add("Program: %s (%s)" % (active["name"], active["platform"]))
        add("Program page: %s" % (active.get("url") or "none"))
    add("Rules confirmed in Shrike: %s" % ("yes" if gate_view.get("rules_read") else "no"))
    add("User-Agent marker: %s" % (gate_view.get("marker") or "none set"))
    add("Speed limit: %s requests per second%s" % (gate_view.get("rate"), " and host" if gate_view.get("pace_per") == "host" else ""))
    add("Accounts in Shrike: %s (the logins are not in this file)" % (", ".join(account_names) or "none"))
    add("Requests in the history: %d" % history_count)
    add("")
    add("SCOPE THAT SHRIKE USES")
    for r in gate_view.get("rows", []):
        add("  %s  [%s]  %s" % (r["target"], r.get("type", ""), r["means"]))
    for x in gate_view.get("include", []):
        add("  %s  [own addition]" % x)
    for x in gate_view.get("exclude", []):
        add("  %s  [never touch]" % x)
    if not (gate_view.get("rows") or gate_view.get("include")):
        add("  No scope chosen.")
    add("")
    add("RULES AND EXCEPTIONS IN SHORT")
    add(page["rules"].strip() or "  Nothing noted.")
    add("")
    it = page["items"]
    for title, state in (("OPEN LEADS", "open"), ("CANDIDATES TO CHECK", "candidate"), ("CLOSED LEADS, NO FINDING", "closed")):
        add(title)
        rows = [x for x in it["lead"] if x["state"] == state]
        for x in rows:
            add("  - %s%s" % (x["text"], "  (request %d)" % x["flow_id"] if x["flow_id"] else ""))
        if not rows:
            add("  None.")
        add("")
    add("DO NOT REPEAT")
    for x in it["avoid"]:
        add("  - " + x["text"])
    if not it["avoid"]:
        add("  Nothing noted.")
    add("")
    add("CLEANUP LIST")
    for x in it["cleanup"]:
        add("  [%s] %s" % ("x" if x["state"] == "done" else " ", x["text"]))
    if not it["cleanup"]:
        add("  Empty.")
    add("")
    add("SAVED REQUESTS")
    for x in it["saved"]:
        where = "%s %s%s -> %s" % (x["method"], x["host"], (x["path"] or "")[:120], x["status"]) if x["method"] else "the request no longer exists"
        add("  %d: %s%s" % (x["flow_id"] or 0, where, "  | " + x["text"] if x["text"] else ""))
    if not it["saved"]:
        add("  None.")
    return Masker().clean("\n".join(L)) + "\n"


def write_handover(page, gate_view, account_names, history_count):
    text = handover_text(page, gate_view, account_names, history_count)
    name = "handover-%s-%s.txt" % (_slug(page["name"] or "general"), time.strftime("%Y%m%d-%H%M"))
    return _write("handovers", name, text), text


def stamp(ts):
    """'13:18:26 UTC (14:18:26 UTC+01:00)': a triager and your own notes can both use it."""
    local = time.localtime(ts)
    off = local.tm_gmtoff or 0
    zone = "UTC%s%02d:%02d" % ("+" if off >= 0 else "-", abs(off) // 3600, abs(off) % 3600 // 60)
    return "%s UTC (%s %s)" % (time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)), time.strftime("%Y-%m-%d %H:%M:%S" if time.gmtime(ts)[:3] != local[:3] else "%H:%M:%S", local), zone)


TOOL = {"proxy": "browser", "proxy-edited": "browser, edited before sending", "proxy-rule": "browser, changed by a rule", "proxy-original": "original, replaced before sending",
        "response-edited": "response edited locally", "abtest": "A/B test", "assistant": "repeater", "session": "session renewal", "parallel": "parallel send",
        "parallel-h2": "parallel send, HTTP/2", "ws-repeater": "WebSocket repeater"}


def sender(f):
    who = f.get("who") or "account not identified"
    return "%s (%s)" % (who, TOOL.get(f["tool"], f["tool"]))


def masker(flows, keep=()):
    m = Masker(keep)
    for f in flows:
        m.flow(f)
    return m


def evidence_text(title, program_name, flows, redact=True, keep=(), masker=None):
    """Requests and responses as an attachment, in English for the triager. The same secret has the same label
    everywhere in the file."""
    if redact and masker is None:
        masker = globals()["masker"](flows, keep)
    clean = masker.clean if redact else (lambda x: x)
    header = masker.header if redact else (lambda k, v: v)
    L = ["EVIDENCE: %s" % title, "Program: %s" % (program_name or "not set"), "Created: %s" % stamp(time.time()), ""]
    L.append("Secrets (cookies, tokens, keys, passwords, codes) are replaced with [masked-N]. The same N is the same value throughout this file."
             if redact else "Secrets are NOT masked in this file.")
    for f in flows:
        L += ["", "=" * 78, "REQUEST %d, %s" % (f["id"], stamp(f["ts"])), "Sent by: %s" % sender(f)]
        if f.get("note"):
            L.append("Step: %s" % clean(f["note"]))
        L.append("=" * 78)
        default = (f["scheme"] == "https" and f["port"] == 443) or (f["scheme"] == "http" and f["port"] == 80)
        L.append("%s %s://%s%s%s" % (f["method"], f["scheme"], f["host"], "" if default else ":%d" % f["port"], clean(f["path"])))
        L += ["%s: %s" % (k, header(k, v)) for k, v in f["req_headers"]]
        b = f["req_body"]
        if b["len"]:
            L += ["", "[binary content, %d bytes]" % b["len"] if b["binary"] else clean(b["text"]) + ("\n[cut, the whole body is %d bytes]" % b["len"] if b["cut"] else "")]
            if f["method"] in ("GET", "HEAD"):
                L.append("[note: a %s with a body]" % f["method"])
        L.append("")
        if f["status"] is None:
            L.append("--- NO RESPONSE: %s ---" % (f["error"] or "unknown error"))
            continue
        L.append("--- RESPONSE %d%s ---" % (f["status"], " after %d ms" % round(f["duration"] * 1000) if f["duration"] is not None else ""))
        L += ["%s: %s" % (k, header(k, v)) for k, v in f["resp_headers"]]
        b = f["resp_body"]
        if b.get("skipped"):
            L += ["", "[content not stored, over 5 MB]"]
        elif b["binary"]:
            L += ["", "[binary content, %d bytes]" % b["len"]]
        elif b["text"]:
            L += ["", clean(b["text"]) + ("\n[cut, the whole response is %d bytes]" % b["len"] if b["cut"] else "")]
        for m in f.get("ws") or []:
            L.append("[WebSocket %s, %s] %s" % ("sent" if m["from_client"] else "received", stamp(m["ts"]), "binary, %d bytes" % m["len"] if m["binary"] else clean(m["text"])))
    return "\n".join(L) + "\n"


def write_evidence(title, program_name, flows, redact=True, keep=()):
    text = evidence_text(title, program_name, flows, redact, keep)
    name = "evidence-%s-%s.txt" % (_slug(title), time.strftime("%Y%m%d-%H%M%S"))
    return _write("evidence", name, text), text
