"""First-hour kit: one page per new paying program, written the moment the radar finds it.

It sorts the scope, pulls the lines that matter out of the brief and names five things to test first. It reads
platform data and stored files only and never contacts a target."""
import os
import re
import time

from . import brief
from .service import SHARED

FOLDER = os.path.join(SHARED, "kits")
KINDS = [("api", r"\bapi\b|graphql|swagger|openapi|^wss?:"), ("mobile", r"android|ios\b|apple|play\.google|google_play|app_store|mobile|testflight"),
         ("source code", r"github\.com|gitlab|source|npmjs|smart.?contract|0x[0-9a-f]{40}"), ("hardware", r"hardware|firmware|device|iot"),
         ("desktop", r"executable|desktop|windows|macos|extension|chromewebstore")]
WEB = re.compile(r"url|web|domain|wildcard|^\*\.|https?:|\.[a-z]{2,}(/|$)", re.I)
# What to pull out of the brief. The first that fits a line wins.
RULES = [("Marker and headers", r"\bheader\b|user.?agent|x-[a-z]+-[a-z]+|custom http"),
         ("Speed and automation", r"rate.?limit|requests? per|per second|throttl|automated|scanner|scanning|brute"),
         ("Accounts", r"credential|test account|sign.?up|register|bugcrowdninja|wearehackerone|intigriti\.me|yeswehack\.ninja|multiple accounts"),
         ("AI", r"\bai\b|ai-generated|llm|chatgpt"),
         ("Payment and duplicates", r"duplicate|first.?to.?find|only for p|we pay|bounty range|known issue"),
         ("Out of scope", r"out.?of.?scope|not accept|non-qualifying|not eligible|ineligible|prohibited|do not|excluded")]
# (signal in scope or brief, what to test). Reading first, account against account last.
TESTS = [(r"widget|embed|iframe|sdk|checkout|payment|postmessage|plugin", "Embedded frames and checkout: whose messages does the page trust? Read the script first."),
         (r"web|https?:|\*\.|url|domain", "Scripts: which values from the page address end up unchecked in an API request that changes something?"),
         (r"api|v1|v2|mobile|android|ios|graphql", "Old version against new, and web against mobile: which check is missing in one of them?"),
         (r"web|account|login|sign|sso|oauth|user", "Account: changing email, phone and linked logins, password reset, and other ways to log in."),
         (r"communit|wiki|blog|forum|event|\*\.", "Sibling apps on the same domain: do they share a session cookie or a key?"),
         (r"coupon|credit|balance|wallet|limit|subscription|trial|plan|reward|free|gift|payment|deposit", "Limits and things that work once: are they counted at the start or at the end?"),
         (r"invite|team|role|organi[sz]ation|member|admin|tenant", "Roles and invitations: what still works after someone has been removed?"),
         (r"booking|reservation|guest|form|lead", "Forms without a login that write to someone else's records."),
         (r".", "Object ids from your account B in requests from your account A. Start with reading."),
         (r".", "The function list in the scripts: which reading functions answer without a login?"),
         (r".", "The same change sent twice at the same moment, on your own object and with the smallest possible value.")]


def sort_scope(rows):
    out = {}
    for ident, kind in rows:
        hay = "%s %s" % (ident, kind)
        name = next((n for n, rx in KINDS if re.search(rx, hay, re.I)), None) or ("web" if WEB.search(hay) else "other")
        out.setdefault(name, []).append(ident)
    return out


def summary(rows):
    s = sort_scope(rows)
    if not s:
        return "Scope: not read yet"
    text = "Scope: " + ", ".join("%d %s" % (len(v), k) for k, v in sorted(s.items(), key=lambda x: -len(x[1])))
    return text + ("" if set(s) - {"hardware", "desktop", "source code", "other"} else " (no web, probably not a fit)")


def pick(lines):
    """Brief lines per topic, shortened. Quotes to find the place in the brief, not a replacement for reading it."""
    out = {}
    for x in lines:
        x = re.sub(r"^[-\s]+", "", x)
        for topic, rx in RULES:
            if re.search(rx, x, re.I):
                got = out.setdefault(topic, [])
                if len(got) < 6 and x not in got:
                    got.append(x if len(x) < 300 else x[:297] + "...")
                break
    return out


def tests(text, n=5):
    return [what for rx, what in TESTS if re.search(rx, text, re.I)][:n]


def render(e, rows, lines, rewards=()):
    s = sort_scope(rows)
    L = ["# Starter kit: %s" % (e.name or e.pid), "",
         "Platform: %s | found %s (local time) | %s" % (e.platform, time.strftime("%Y-%m-%d %H:%M"), e.url), "",
         "## The first hour",
         "- [ ] 0-10 min: read the whole brief yourself. The lines below are only extracts and may have missed something.",
         "- [ ] Choose the program in Shrike, set the marker and the speed limit, and confirm the rules.",
         "- [ ] 10-20 min: create test accounts.",
         "- [ ] 20-30 min: click through the site in the test browser, so that the scripts are saved.",
         "- [ ] 30-60 min: the tests below, from the top.",
         "- [ ] Found something: run the one test that could prove you wrong, then report it.", "", "## Scope", summary(rows), ""]
    for k, v in s.items():
        L.append("**%s**" % k.capitalize())
        L += ["- `%s`" % x for x in v[:40]] + (["- ... and %d more" % (len(v) - 40)] if len(v) > 40 else []) + [""]
    if rewards:
        L += ["## Rewards"] + ["- " + x for x in rewards] + [""]
    L.append("## From the brief")
    got = pick(lines)
    for topic, _ in RULES:
        if topic in got:
            L += ["**%s**" % topic] + ["- " + x for x in got[topic]] + [""]
    if not lines:
        L += ["The brief could not be fetched automatically for %s. Paste it in under Program brief in Shrike." % e.platform, ""]
    L += ["## Five tests to start with", "Suggestions based on words in the scope and the brief. What the brief forbids always comes first."]
    L += ["%d. %s" % (i, w) for i, w in enumerate(tests(" ".join([i for i, _ in rows] + [t for _, t in rows] + list(lines))), 1)]
    return "\n".join(L) + "\n"


def write(store, e):
    rows = store.scope_rows(e.platform, e.pid)
    active = {"platform": e.platform, "pid": e.pid, "name": e.name, "url": e.url}
    lines, rewards = brief.lines(active), []
    if e.platform == "bugcrowd":
        try:
            if not lines:
                brief.fetch_bugcrowd(active)
                lines = brief.lines(active)
            rewards = ["%s: %s" % (g["name"], g["rewards"]) for g in brief.state(active)["groups"] if g["in_scope"] and g["rewards"]]
        except Exception:
            pass        # the page is still useful without the brief
    os.makedirs(FOLDER, exist_ok=True)
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", "%s_%s_%s" % (time.strftime("%Y-%m-%d"), e.platform, e.name or e.pid))[:90]
    path = os.path.join(FOLDER, name + ".md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(render(e, rows, lines, rewards))
    return path
