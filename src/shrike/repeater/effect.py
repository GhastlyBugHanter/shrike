"""Can this request change something? Asked before a tool sends it: reading goes, anything else must be meant."""
import json
import re
import urllib.parse

READ = ("GET", "HEAD", "OPTIONS")
# Whole words in the address that say a GET does something. Past forms (deleted, cancelled) are filters, not actions.
WORDS = {"delete", "remove", "destroy", "erase", "purge", "wipe", "cancel", "terminate", "revoke", "disable", "deactivate", "suspend",
         "unsubscribe", "unlink", "disconnect", "logout", "signout", "logoff", "approve", "reject", "accept", "decline", "confirm", "activate",
         "reset", "transfer", "refund", "radera", "avsluta", "loggaut", "supprimer", "resilier", "deconnexion"}
PAIRS = {"log": ("out", "off"), "sign": ("out", "off"), "opt": ("out",)}
VERB_KEYS = re.compile(r"^_?(action|do|op|cmd|command|method|operation|operation_name|task|event|func|function)$")
STATIC = re.compile(r"\.(js|mjs|css|map|svg|png|jpe?g|gif|webp|ico|woff2?|ttf)$", re.I)
OVERRIDE = re.compile(r"^x-(http-)?method(-override)?$", re.I)


def _simple(s):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", urllib.parse.unquote(s))
    return re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_").lower()


def _word(text):
    parts = _simple(text).split("_")
    for i, p in enumerate(parts):
        if p in WORDS:
            return p
        if p in PAIRS and i + 1 < len(parts) and parts[i + 1] in PAIRS[p]:
            return p + " " + parts[i + 1]
    return ""


def word(path):
    """The word in an address that says it does something, or ''."""
    p, _, query = (path or "").partition("?")
    if STATIC.search(p):
        return ""
    for seg in p.split("/"):
        w = _word(seg)
        if w:
            return w
    for pair in re.split(r"[&;]", query):
        k, _, v = pair.partition("=")
        w = _word(k) or (_word(v) if VERB_KEYS.match(_simple(k)) else "")
        if w:
            return w
    return ""


def _graphql_reads(text):
    bare = re.sub(r"#[^\n]*", "", text or "").strip()
    return bool(bare) and not re.search(r"\b(mutation|subscription)\b", bare) and bool(re.match(r"(query\b|\{|fragment\b)", bare))


def reason(method, path="", body="", headers=()):
    """Why this may change something, or '' for a plain read."""
    m = (method or "").upper()
    other = next((v.strip().upper() for k, v in headers or () if OVERRIDE.match(k)), "")
    if other and other not in READ:
        return "A header asks the server to treat the request as %s." % other[:20]
    if m not in READ:
        if m == "POST" and body:
            try:                                     # a GraphQL read is a POST that changes nothing
                q = json.loads(body)
                if isinstance(q, dict) and isinstance(q.get("query"), str) and _graphql_reads(q["query"]):
                    return ""
            except ValueError:
                pass
        return "%s may change something." % m
    query = dict(urllib.parse.parse_qsl((path or "").partition("?")[2]))
    if query.get("_method", "").upper() not in ("",) + READ:
        return "The address asks the server to treat the request as %s." % query["_method"].upper()[:20]
    if re.match(r"\s*(mutation|subscription)\b", query.get("query", "")):
        return "The address contains a GraphQL mutation."
    w = word(path)
    return "The address contains the word %s, so even %s may change something." % (w, m) if w else ""
