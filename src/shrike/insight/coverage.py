"""What is left to test: reads the coverage matrix, the feature map and the do-not-retest list from the target's
file in playbook\\targets. Read only - the files are written by you and your assistants."""
import json
import os
import re

from ..radar.service import ROOT, SHARED

FOLDER = os.path.join(ROOT, "playbook", "targets")
CHOICES = os.path.join(SHARED, "coverage_files.json")
ORDER = ["not yet", "surface", "needs ok", "hit", "held", "deep", "absent", "excluded"]
NAME = re.compile(r"^[A-Za-z0-9_.-]{1,80}\.md$")


def files():
    try:
        return sorted(f for f in os.listdir(FOLDER) if NAME.match(f) and not f.startswith("_"))
    except OSError:
        return []


def _choices():
    try:
        with open(CHOICES, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def choose(program, name):
    if name and name not in files():
        raise ValueError("That file is not in playbook\\targets.")
    d = _choices()
    d[program] = name
    tmp = CHOICES + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
    os.replace(tmp, CHOICES)


def pick(program, title):
    """The file you chose for this program, or the one whose name fits its title."""
    have, chosen = files(), _choices().get(program)
    if chosen in have:
        return chosen
    flat = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
    fits = [f for f in have if len(flat(f[:-3])) >= 4 and flat(f[:-3]) in flat(title or "")]
    return max(fits, key=len) if fits else ""


CLASSES = [("Access", "Reading another account's objects (IDOR)"), ("Access", "Changing another account's objects"), ("Access", "Functions for a higher role"), ("Access", "What still works after a member is removed"),
           ("Login", "Password reset"), ("Login", "Changing email or phone"), ("Login", "OAuth and linked logins"), ("Login", "Two-factor login"), ("Login", "Sessions after logout and password change"),
           ("Browser", "Reflected and stored XSS"), ("Browser", "DOM XSS and postMessage"), ("Browser", "CSRF on changes"), ("Browser", "CORS with credentials"), ("Browser", "Open redirects in a chain"),
           ("Server", "SSRF"), ("Server", "SQL and NoSQL injection"), ("Server", "Template and command injection"), ("Server", "File upload and download"), ("Server", "Path traversal"), ("Server", "Request smuggling"),
           ("Logic", "Race conditions"), ("Logic", "Limits, prices and vouchers"), ("Logic", "Steps done in the wrong order"), ("Data", "Too much data in responses"), ("Data", "Caches that mix users"), ("API", "Old API versions"), ("API", "GraphQL")]


def create(program, title):
    """A new file for the program, with the common vulnerability classes to tick off. Never writes over a file."""
    name = (re.sub(r"[^A-Za-z0-9]+", "-", title or "").strip("-").lower()[:60] or "target") + ".md"
    path = os.path.join(FOLDER, name)
    if os.path.exists(path):
        raise ValueError("There is already a file called %s. Choose it in the list." % name)
    os.makedirs(FOLDER, exist_ok=True)
    text = ["# %s" % title, "", "Status can be: not yet, surface (only looked at), held (tested, it is safe), hit (a finding), excluded (the rules forbid it).", "",
            "## Coverage", "", "| Area | Class | Status | Note |", "|---|---|---|---|"] + ["| %s | %s | not yet | |" % c for c in CLASSES]
    text += ["", "## Feature map", "", "| Feature | Status | Note |", "|---|---|---|", "", "## Closed", "", ""]
    with open(path, "x", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(text))
    choose(program, name)
    return name


def _cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def parse(text):
    out = {"matrix": [], "features": [], "closed": [], "open": []}
    section, head = "", None
    for line in text.replace("\r\n", "\n").split("\n"):
        if re.match(r"^#{1,4} ", line):
            section, head = line.lstrip("# ").strip().lower(), None
            continue
        if line.startswith("|"):
            c = _cells(line)
            if head is None:
                head = [x.lower() for x in c]
            elif not all(re.fullmatch(r":?-+:?", x or "-") for x in c) and "status" in head:
                at = head.index("status")
                if len(c) <= at:
                    continue
                row = {"area": c[0] if at >= 2 else "", "name": c[at - 1] if at else c[0], "status": c[at].strip("*` "), "note": " | ".join(c[at + 1:]).strip()}
                key = "matrix" if section.startswith("coverage") else "features" if "feature map" in section else ""
                if key:
                    out[key].append(row)
            continue
        head = None if not line.strip() else head
        if line.startswith("- ") and line[2:].strip():
            if section.startswith("closed"):
                out["closed"].append(line[2:].strip()[:600])
            elif section.startswith("open"):
                out["open"].append(line[2:].strip()[:600])
    rank = lambda r: next((i for i, s in enumerate(ORDER) if r["status"].lower().startswith(s)), len(ORDER))
    out["matrix"].sort(key=rank)
    out["features"].sort(key=rank)
    return out


def view(program, title):
    name = pick(program, title)
    d = {"file": name, "folder": FOLDER, "title": title or "", "files": files(), "matrix": [], "features": [], "closed": [], "open": [], "left": 0}
    if name:
        with open(os.path.join(FOLDER, name), encoding="utf-8", errors="replace") as f:
            d.update(parse(f.read()))
        d["left"] = sum(1 for r in d["matrix"] + d["features"] if r["status"].lower().startswith(("not yet", "surface")))
        d["changed"] = os.path.getmtime(os.path.join(FOLDER, name))
    return d


# ---- reports named BUILD_DIFF_*.md in the reports folder ------------------------------------------
REPORTS = os.path.join(ROOT, "reports")
DIFF = re.compile(r"^BUILD_DIFF_[A-Za-z0-9_.-]{1,160}\.md$")


def build_reports():
    try:
        got = [f for f in os.listdir(REPORTS) if DIFF.match(f)]
    except OSError:
        return []
    out = [{"name": f, "ts": os.path.getmtime(os.path.join(REPORTS, f)), "size": os.path.getsize(os.path.join(REPORTS, f))} for f in got]
    return sorted(out, key=lambda x: -x["ts"])[:200]


def build_report(name):
    if not DIFF.match(name or "") or not os.path.isfile(os.path.join(REPORTS, name)):
        raise ValueError("That report does not exist.")
    with open(os.path.join(REPORTS, name), encoding="utf-8", errors="replace") as f:
        return f.read(600_000)
