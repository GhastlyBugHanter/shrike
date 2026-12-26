"""One way to hide secrets, used by the evidence export, the evidence images, the handover and everything an
assistant reads.

A text is read for places that name a secret: login headers and cookies, JSON, form fields, addresses (also inside
each other), form uploads, HTML, XML, scripts, and known key formats. Those values are hidden where they stand, and
the ones long and mixed enough to be recognised are hidden wherever else they turn up. The same secret always gets
the same label, so a reader can still see that the token in step 3 is the one from step 1.

It cannot know that a value is secret if nothing says so. Always read a file before sharing it."""
import base64
import hashlib
import hmac
import html
import json
import re
import unicodedata
import urllib.parse

from .. import access
from ..ab.accounts import SESSION_NAME

# The last word of a field name decides. Names are first made alike: accessToken, access-token, user[access_token].
FIELD = re.compile(
    r"(^|_)(pass(word|wd|phrase|code|wort|ord)?s?|pwd|pw|psw|pswd|mot_?de_?passe|mdp|contrasena|clave|kennwort|losenord|wachtwoord|senha|palavra_?passe|parola|salasana|adgangskode|haslo|heslo|jelszo|sifre|ssn|social_?security(_?(number|no))?|national_?id(_?number)?|personnummer|(security|secret)_?answer|secret|token|tokens|jwt|otp|totp|pin|cvc|cvv|cvn|"
    r"api_?keys?|private_?key|signing_?key|access_?key|secret_?key|session|session_?id|sid|credential|credentials|signature|sig|hmac|"
    r"authorization|cookie|cookies|csrf|xsrf|nonce|saml_?(response|request)|samlart|"
    r"(otp|sms|mfa|totp|two_?factor|verification|verify|recovery|backup|reset|security|login|access|invite|auth|authorization|confirmation|one_?time|magic)_?codes?|"
    r"card_?(number|num|no)|pan|cc_?(number|num)|security_?code)$|(password|passwd|pwd|token|secret|otp|passphrase)(_?(confirm|confirmation|repeat|again|new|old|current|plain|value|hash|\d{1,2}))+$|"
    r"token$|password$|secret$|apikey$", re.I)
MAYBE = re.compile(r"(^|_)(code|auth|refresh|key|assertion|hash|state|ticket)$", re.I)       # secret only if the value looks it
NOT_FIELD = re.compile(r"^(max|min|num|total|has|is|use|uses|count|n|require[sd]?|show|forgot|enable[sd]?)_|(credential|token|key)_id$", re.I)
NUMERIC = re.compile(r"(pass|pwd|(^|_)psw|(^|_)pw$|ssn|social_?security|national_?id|personnummer|otp|pin|cvc|cvv|cvn|code|card|(^|_)pan$|cc_)", re.I)
HEADER = re.compile(r"secret|signature|credential|password|jwt|access-?key|(^|[-_])auth([-_]|$)|(^|-)otp$", re.I)
FORMATS = [("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?")),
           ("key", re.compile(r"\b(?:api|sdk|mob|rel|client|test|live)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")),
           ("key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}|\bxox[abeprs]-[0-9A-Za-z-]{10,}|\bgh[pousr]_[0-9A-Za-z]{30,}|"
                              r"\bgithub_pat_[0-9A-Za-z_]{30,}|\b[spr]k_(?:live|test)_[0-9A-Za-z]{12,}|\bya29\.[0-9A-Za-z_.-]{20,}|\bglpat-[0-9A-Za-z_-]{18,}")),
           ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)")),
           ("trigger", re.compile(r"(?<=/triggers/)[^\s\"'<>\\]{12,}"))]
_V0 = r'[^"\\]*(?:\\.[^"\\]*)*'
JSON0 = re.compile(r'(?<!\\)"([^"\\\r\n]{1,80})"\s*:\s*"(%s)"' % _V0, re.S)
JSONN = re.compile(r'(?<!\\)(\\+)"([^"\\\r\n]{1,80})\1"\s*:\s*\1"((?:(?!\1").)*?)\1"', re.S)          # JSON inside a JSON string
ARRAY = re.compile(r'(?<!\\)(\\*)"([^"\\\r\n]{1,80})\1"\s*:\s*\[([^\[\]{}]{2,20000})\]')
ITEM = re.compile(r'(?<!\\)(\\*)"((?:(?!\1").)+?)\1"', re.S)
NUMBER = re.compile(r'(?<!\\)(\\*)"([^"\\\r\n]{1,80})\1"\s*:\s*(\d{3,19})(?=\s*[,}\]\r\n]|\\)')
CODE = re.compile(r"""(?<![\w$"'\\])([A-Za-z_$][\w$]{2,60})\s*[:=]\s*(\\*["'`])((?:(?!\2)[^\r\n]){1,4000}?)\2""")
PAIR = re.compile(r"""(?:^|(?<=[?&;,#\s"'>(])|(?<=\\u0026)|(?<=&amp;)|(?<=%26)|(?<=%3F)|(?<=%3f)|(?<=%23)|(?<=%2526)|(?<=%253F))"""
                  r"""([A-Za-z_](?:[\w.\[\]-]|%5B|%5D|%5b|%5d){0,80})(=|%3D|%3d|%253D|\\u003d)((?:(?!%26|%2526|\\u0026|&amp;|\\")[^&\s"'<>#;]){1,16000})""")
PART = re.compile(r'form-data;[^\S\r\n]*name="([^"\r\n]{1,200})"[^\S\r\n]*\r?\n(?:[^\r\n]{1,500}\r?\n){0,8}\r?\n(.*?)(?=\r?\n--)', re.S)
TAG = re.compile(r"<(?:input|meta)\b[^>]{0,2000}>", re.I)
ATTR = re.compile(r"""\b(name|id|property|value|content)\s*=\s*(\\?["'])(.*?)\2""", re.I | re.S)
XML = re.compile(r"<(?:[\w.-]+:)?([A-Za-z_][\w.-]{1,60})(?:\s[^<>]*)?>([^<>]{1,16000})</")
# Shapes that hide the name or the value from the patterns above: an address inside a parameter, settings files, name and
# value side by side, and letters written as \\u005f.
INNER = re.compile(r"(?:%(?:25)*(?:3F|26|23))([A-Za-z_][\w.-]{0,80})%(?:25)*3D((?:(?!%(?:25)*26)[^&\s\"'<>#;]){1,16000})", re.I)
LINE = re.compile(r"^[ \t]*(?:- )?([A-Za-z_][\w.-]{1,60}):[ \t]+([^\s\"'{}\[\],]{4,4000})[ \t]*\r?$", re.M)
SIDE = re.compile(r'(?<!\\)(\\*)"(?:name|key|field|id|header)\1"\s*:\s*\1"([^"\\\r\n]{1,80})\1"\s*,\s*\1"(?:value|val|content)\1"\s*:\s*\1"((?:(?!\1").){1,8000}?)\1"', re.I | re.S)
SIDE2 = re.compile(r'(?<!\\)(\\*)"(?:value|val|content)\1"\s*:\s*\1"((?:(?!\1")[^\r\n]){1,8000}?)\1"\s*,\s*\1"(?:name|key|field|id|header)\1"\s*:\s*\1"([^"\\\r\n]{1,80})\1"', re.I)
SPELLED = re.compile(r'"((?:[^"\\\r\n]|\\u[0-9a-f]{4}){1,200})"\s*:\s*"(%s)"' % _V0, re.I | re.S)
PACKED = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,400000}(?:\r?\n[A-Za-z0-9+/_-]{1,200})*={0,2}(?![A-Za-z0-9+/_-])")
CARD = re.compile(r"(?<![\w.-])(?:4\d{3}|5[1-5]\d\d|2[2-7]\d\d|6(?:011|5\d\d))([ -]?)\d{4}\1\d{4}\1\d{4}(?![\w.-])|(?<![\w.-])3[47]\d{2}([ -]?)\d{6}\2\d{5}(?![\w.-])")
BEARER = re.compile(r"\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{12,})", re.I)
USERINFO = re.compile(r"://[^\s/@:\"'<>]{1,200}:([^\s/@\"'<>]{1,200})@")
SEGMENT = re.compile(r"/(?:[\w-]*(?:reset|verif|confirm|activat|invit|magic|unsubscribe|recover|token|secret|one-?time)[\w-]*)/([A-Za-z0-9_.~=-]{12,})", re.I)
# Running text. Words such as code, kod and password are looked up first; each then costs one short, anchored look.
_GAP = r"(?:\s|&nbsp;|\\[nrt]|\\?/|[*_:=\"'“”»«>-]|<[^<>]{0,300}>){0,40}"
_CODE = (r"(?:[A-Z]{1,3}-)?(?:\d{4,10}|\d{2,4}(?:[ -]\d{2,4}){1,3}|(?=[A-Za-z]{0,11}\d)[A-Za-z0-9]{4,12}(?:-[A-Za-z0-9]{3,12}){0,4}|"
         r"(?=[A-Za-z-]{0,20}\d)[A-Za-z0-9]{3}(?:-[A-Za-z0-9]{3,12}){1,4})(?![\w-])")
_IS = r"(?:is|are|är|est|ist|es|blir|below|nedan)"
_FOR = (r"(?:log-?in|log in|sign-?in|sign in|verif\w*|security|access|confirm\w*|one[- ]?time|2fa|mfa|two[- ]factor|sms|otp|auth\w*|recovery|back-?up|reset|"
        r"invit\w*|activation|inloggning\w*|engångs|säkerhets|bekräft\w*|reserv|återställ\w*|inbjud\w*|aktivering\w*|connexion|vérification|sécurité|"
        r"your|din|ditt|dina|votre|vos|ihr|tu)")
WORD = re.compile(r"(?i)(codes?|codice|c[oó]digo|kod(?:en|er|erna)?|pin|otp|password|lösenord(?:et)?|mot de passe|passwort)(?![A-Za-zÅÄÖåäö_])")
DIGIT = re.compile(r"\d")
AFTER = re.compile(r"(?i)(?:[^\n<>{}\"\d]{0,40}?\b%s\b)?%s(%s)" % (_IS, _GAP, _CODE))
AFTER_PASS = re.compile(r"(?i)(?:<[^<>]{0,300}>|\s){0,6}(?:(?:is|är|est|ist)\b|[:=])%s([^\s<>\"'\\]{4,64})" % _GAP)
QUALIFIED = re.compile(r"(?i)(?<![A-Za-zÅÄÖåäö])%s[\s-]{0,3}(?:[\w-]{1,20}\s){0,3}$" % _FOR)
IS_WORD = re.compile(r"(?i)\b(is|är|est|ist|es)\s")
BEFORE = re.compile(r"(?i)(?<![\w-])(%s)[\s*<>/\w\"'=-]{0,40}?\b(?:is|är|est|ist|es)\s+(?:%s)\b[^\n<>\d]{0,40}$" % (_CODE, _FOR))
USE = re.compile(r"(?i)\b(?:use|enter|type|ange|använd|skriv(?: in)?|saisissez|entrez)\s(?:the\s|koden\s|code\s|kod\s|le code\s){0,2}%s(%s)%s(?:to|as|for|för|som|pour)\b"
                 r"[^\n<>]{0,40}?(?:sign|log|verif|code|kod|access|continu|confirm|bekräft|connect)" % (_GAP, _CODE, _GAP))
NOT_CODE = re.compile(r"(?i)(?:error|status|zip|postal|post|country|area|response|exit|http|currency|product|item|source|language|region|reason|fel|postnummer|lands?|rikt|streck|"
                      r"käll|bar|qr|promo|discount|rabatt|kampanj|vat|sic|tax|färg|color|colour|dress|morse|uni|en|de|trans)[\s_-]*$")
LIST_HEAD = re.compile(r"(?i)(?:back-?up|recovery|reserv|återställnings|räddnings|secours|wiederherstellungs)[\s-]{0,3}(?:codes?|kod(?:erna|er|en)?)(?!\w)")
_ITEM = r"((?=[A-Za-z-]{0,20}\d)[A-Za-z0-9]{4,12}(?:[ -][A-Za-z0-9]{4,12}){0,4}|[a-z]{4,6}(?:-[a-z]{4,6}){1,3})(?![\w-])"
_SEP = r"(?:[\s,;.:|*•\[\]()\"'>/-]|\\[nrt\"]|&nbsp;|\d{1,2}[.)]\s|(?:och|and|or|eller|samt|et|und)\s|<[^<>]{0,300}>)"
LIST_ITEM = re.compile(_SEP + "{1,60}" + _ITEM)
LIST_FIRST = re.compile(r"[^{}]{0,160}?(?=(?:[\s>:\"'\[]|\\n)(?:\d{1,2}[.)]\s)?" + _ITEM + ")")
LINK = re.compile(r"(?i)/(?:invite?s?|invitations?|join|accept|signup|sign-up|register|login|auth|magic|activate|verify|confirm|reset|share|i|inbjudan|bjud-in)/([A-Za-z0-9_.~=-]{8,})")
LINK_FIELD = re.compile(r"(?i)(^|_)(invite|invitation|inv|join|magic|ott|otc|share|referral|passcode)(_(id|key|hash|link|ref))?$")
PLAIN = re.compile(r"^(bearer|basic|null|none|nil|true|false|undefined|invalid|expired|missing|required|optional|string|text|password|token|secret|\*+|•+|\[.*\]|\{\{?[\w. ]*\}?\}|\$\{?[\w.]+\}?|<[\w ]*>)$", re.I)
CONSTANT = re.compile(r"^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$")
HIDDEN = ("[masked", "[hidden", "[maskerat", "[dold", "%5Bmasked", "%5Bhidden", "%5Bmaskerat", "%5Bdold")     # some of them are in older histories


NO_PASSWORD = re.compile(r"(?i)(required|incorrect|invalid|too|not|must|wrong|fel|felaktigt|ogiltigt|obligatorisk\w*)\b|[{$(!]|function|this\.|\w+\.\w+[(.]|\w+\(")


def _unpacked(v):
    """The readable text inside a base64 value, or ''. Random keys and pictures give ''."""
    v = re.sub(r"\s+", "", v).rstrip("=").replace("-", "+").replace("_", "/")
    try:
        if not re.match(rb"[\t\r\n -~]{12}", base64.b64decode(v[:16])):
            return ""
        raw = base64.b64decode(v + "=" * (-len(v) % 4)).decode("utf-8")
    except ValueError:
        return ""
    return raw if re.search(r"[=:]", raw) and sum(c.isprintable() or c in "\r\n\t" for c in raw) == len(raw) else ""


def random_looking(v):
    """AbC3dEfG9 and qWeRtYuIoP yes; settings, v2-beta and welcome-page no."""
    v = v[:400]                                # enough to tell, whatever length a page sends
    if re.search(r"\d", v) and re.search(r"[A-Za-z]", v):
        return len(v) >= 8 and len(re.findall(r"\d", v)) >= 2
    return bool(re.search(r"[a-z][A-Z]\w*[a-z][A-Z]|[A-Z]{2,}[a-z]+[A-Z]", v)) and "-" not in v


def simple(name):
    """accessToken, access-token, user[access_token] and ACCESS.TOKEN all become access_token."""
    n = unicodedata.normalize("NFKD", urllib.parse.unquote(name).strip().replace("ł", "l").replace("ı", "i"))      # contraseña, lösenord
    n = "".join(c for c in n if not unicodedata.combining(c))
    n = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", n)
    return re.sub(r"[^A-Za-z0-9]+", "_", n).strip("_").lower()


def strong(v):
    """Long and mixed enough to be replaced anywhere it turns up, not just where a name says what it is."""
    return len(v) >= 12 and bool(re.search(r"\d", v)) and bool(re.search(r"[A-Za-z]", v)) and not re.search(r"\s", v) \
        and not CONSTANT.match(v) and not re.match(r"^(https?:|/)", v) and not re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:.]+Z?([+-]\d\d:?\d\d)?", v)


def named(name, value):
    """Does this name say that this value is secret?"""
    n = simple(name)
    v = value.strip()
    if not v or len(v) < 2 or PLAIN.match(v) or v.startswith(HIDDEN) or NOT_FIELD.search(n):
        return False
    if FIELD.search(n):
        return not re.match(r"^(reset|change|forgot)_", n) or not re.match(r"^(/|https?:)", v)
    if LINK_FIELD.search(n):
        return len(v) >= 6 and random_looking(v)
    if MAYBE.search(n):
        if n.endswith("code") and NOT_CODE.search(n[:-4]):
            return False                      # error_code, zip_code, country_code
        if n == "key" and random_looking(v):
            return True
        return bool(re.fullmatch(r"\d{4,10}", v)) and n.endswith("code") or strong(v) and (len(v) >= 16 or not n.endswith(("key", "hash", "state")))
    return False


def _plain(v):
    for _ in range(3):
        v = urllib.parse.unquote_plus(v)
    return v


def _luhn(digits):
    """The check digit of a payment card, so that ordinary long numbers are left alone."""
    return sum(sum(divmod(int(d) * (1 + i % 2), 10)) for i, d in enumerate(reversed(digits))) % 10 == 0


def login_header(name):
    low = name.lower().lstrip(":")
    return low in ("cookie", "set-cookie", "sec-websocket-protocol") or bool(SESSION_NAME.search(low) or HEADER.search(low)) and low not in ("authority", "www-authenticate")


class Masker:
    def __init__(self, keep=(), label=None):
        self.keep = {k.strip() for k in keep or () if k and k.strip()}
        self.found = {}                          # secrets replaced wherever they appear
        self._labels, self._custom, self._rx = {}, label, None

    # -- finding
    def _spans(self, s, deep=0):
        """(start, end) of every value in the text that its surroundings say is secret."""
        out = []
        add = lambda a, b: out.append((a, b)) if b > a else None
        for _, rx in FORMATS:
            for m in rx.finditer(s):
                add(*m.span())
        if '"' in s:
            for rx, k, v in ((JSON0, 1, 2), (JSONN, 2, 3)):
                for m in rx.finditer(s):
                    if named(m.group(k), m.group(v)):
                        add(*m.span(v))
            for m in ARRAY.finditer(s):
                for x in ITEM.finditer(m.group(3)):
                    if named(m.group(2), x.group(2)):
                        add(m.start(3) + x.start(2), m.start(3) + x.end(2))
            for m in NUMBER.finditer(s):
                n = simple(m.group(2))
                if NUMERIC.search(n) and named(m.group(2), m.group(3)) and (n != "code" or len(m.group(3)) >= 4):
                    add(*m.span(3))
        for m in PAIR.finditer(s):
            if named(m.group(1), urllib.parse.unquote_plus(m.group(3))):
                add(*m.span(3))
        for m in CODE.finditer(s):
            v = m.group(3)
            # in a script only values that look like secrets; in a short text (a GraphQL query, say) any of them
            if named(m.group(1), v) and (strong(v) or len(s) < 20000 and not re.search(r"\s", v)):
                add(*m.span(3))
        if 'name="' in s and "form-data" in s:
            for m in PART.finditer(s):
                if named(m.group(1), m.group(2)):
                    add(*m.span(2))
        if "<" in s:
            for t in TAG.finditer(s):
                a = {m.group(1).lower(): m for m in ATTR.finditer(t.group(0))}
                val, name = a.get("value") or a.get("content"), a.get("name") or a.get("id") or a.get("property")
                if val and name and named(name.group(3), val.group(3)):
                    add(t.start() + val.start(3), t.start() + val.end(3))
            for m in XML.finditer(s):
                if named(m.group(1), m.group(2)):
                    add(*m.span(2))
        if "%" in s:
            for m in INNER.finditer(s):
                if named(m.group(1), _plain(m.group(2))):
                    add(*m.span(2))
        for m in LINE.finditer(s):
            if named(m.group(1), m.group(2)):
                add(*m.span(2))
        if '"' in s:
            for rx, k, v in ((SIDE, 2, 3), (SIDE2, 3, 2)):
                for m in rx.finditer(s):
                    if named(m.group(k), m.group(v)):
                        add(*m.span(v))
            if "\\u" in s:
                for m in SPELLED.finditer(s):
                    if "\\u" in m.group(1) and named(re.sub(r"\\u([0-9a-fA-F]{4})", lambda x: chr(int(x.group(1), 16)), m.group(1)), m.group(2)):
                        add(*m.span(2))
        for m in CARD.finditer(s):
            if _luhn(re.sub(r"\D", "", m.group(0))):
                add(*m.span())
        for m in BEARER.finditer(s):
            if strong(m.group(1)) or len(m.group(1)) >= 20:
                add(*m.span(1))
        for m in USERINFO.finditer(s):
            add(*m.span(1))
        for m in SEGMENT.finditer(s):
            if strong(m.group(1)):
                add(*m.span(1))
        for m in LINK.finditer(s):
            if random_looking(m.group(1)):
                add(*m.span(1))
        out += self._said(s)
        if deep < 2:
            for m in PACKED.finditer(s):
                inner = _unpacked(m.group(0))
                if inner and self._spans(inner, deep + 1):
                    add(*m.span())
        return out

    @staticmethod
    def _said(s):
        """Codes and passwords told in plain words: "Your login code is 482913", "482 913 är din kod", lists of backup codes."""
        out = []
        for w in WORD.finditer(s):
            a, b, word = w.start(), w.end(), w.group(1).lower()
            joined = a > 0 and (s[a - 1].isalpha() or s[a - 1] == "_")         # engångskod, passcode; but also error_code, unicode
            if word in ("password", "passwort", "mot de passe") or word.startswith("lösenord"):
                m = AFTER_PASS.match(s, b, b + 420)
                if m and not joined:
                    v = m.group(1).rstrip(".,;)")
                    if not PLAIN.match(v) and (re.search(r"[\d\W]", v) or len(v) >= 8) and not NO_PASSWORD.match(v):
                        out.append((m.start(1), m.start(1) + len(v)))
                continue
            before = s[max(0, a - 60):a]
            if NOT_CODE.search(before[-20:]) or joined and (s[a - 1] == "_" or not (word.startswith("kod") or before[-4:].lower() == "pass")):
                continue
            if DIGIT.search(s, b, b + 90) or "<" in s[b:b + 40]:
                m = AFTER.match(s, b, b + 420)
                if m and (joined or word == "koden" or QUALIFIED.search(before) or before[-4:].lower() == "the " and len(re.sub(r"\D", "", m.group(1))) >= 6):
                    out.append(m.span(1))
                    continue
            if DIGIT.search(before) and IS_WORD.search(before):
                m = BEFORE.search(before)
                if m:
                    out.append((a - len(before) + m.start(1), a - len(before) + m.end(1)))
        for m in USE.finditer(s):
            out.append(m.span(1))
        at = 0
        for n, w in enumerate(LIST_HEAD.finditer(s)):
            if n >= 500 or w.end() < at:
                continue
            end = min(len(s), w.end() + 4000)
            first = LIST_FIRST.match(s, w.end(), end)
            at = first.end() if first else w.end()
            for _ in range(40):
                m = LIST_ITEM.match(s, at, end)
                if not m:
                    break
                out.append(m.span(1))
                at = m.end(1)
        return out

    def _add(self, value):
        """Remembers a value, and the shapes it takes in addresses and JSON."""
        for v in {value, urllib.parse.unquote(value), urllib.parse.unquote_plus(value), html.unescape(value), value.replace("\\/", "/"),
                  urllib.parse.quote(value, safe=""), value.rstrip("\\")}:
            v = v.strip()
            if strong(v) and v not in self.keep and not v.startswith(HIDDEN) and v not in self.found:
                self.found[v] = True
                self._rx = None

    def headers(self, pairs):
        for k, v in pairs or []:
            if login_header(k):
                for a, b in self._header_spans(k, v):
                    self._add(v[a:b])
            else:
                self.text(v)

    def text(self, s):
        for a, b in self._spans(s or ""):
            self._add(s[a:b])

    def flow(self, f):
        self.headers(f["req_headers"])
        self.headers(f["resp_headers"])
        self.text(f["path"])
        for b in (f["req_body"], f["resp_body"]):
            self.text(b.get("text") or "")
        for m in f.get("ws") or []:
            self.text(m.get("text") or "")
        return self

    # -- replacing
    def label(self, value, kind=""):
        if value not in self._labels:
            self._labels[value] = self._custom(value, kind) if self._custom else "[masked-%d]" % (len(self._labels) + 1)
        return self._labels[value]

    def _anywhere(self, s):
        if self._rx is None:
            vals = sorted(self.found, key=len, reverse=True)
            self._rx = re.compile("|".join(map(re.escape, vals))) if vals else False
        return [m.span() for m in self._rx.finditer(s)] if self._rx else []

    def _replace(self, s, spans):
        spans = sorted(((a, b) for a, b in spans if s[a:b].strip() not in self.keep and not s[a:b].startswith(HIDDEN)), key=lambda x: (x[0], -x[1]))
        out, at = [], 0
        for a, b in spans:
            if b <= at:
                continue
            a = max(a, at)
            out += [s[at:a], self.label(s[a:b])]
            at = b
        return "".join(out) + s[at:]

    def clean(self, s):
        """The text with every secret in it replaced."""
        return self._replace(s, self._spans(s) + self._anywhere(s)) if s else s

    def _header_spans(self, k, v):
        low = k.lower()
        if low in ("cookie", "set-cookie"):
            out, at = [], 0
            for n, part in enumerate(v.split(";")):
                if low == "set-cookie" and n:
                    break
                eq = part.find("=")
                a = at + (eq + 1 if eq >= 0 else len(part) - len(part.lstrip()))
                out.append((a, at + len(part)))
                at += len(part) + 1
            return out
        if low == "sec-websocket-protocol":
            return [m.span() for m in re.finditer(r"[^,\s]+", v) if len(m.group(0)) >= 16]
        m = re.match(r"^\s*([A-Za-z][A-Za-z0-9-]*)\s+(?=\S)", v)
        return [(m.end(), len(v))] if m else [(0, len(v))]

    def header(self, k, v):
        """One header value. In a login header or a cookie everything is hidden, however ordinary it looks."""
        return self._replace(v, self._header_spans(k, v)) if v and login_header(k) else self.clean(v)

    def left(self, s):
        """Known key formats still readable in a finished text."""
        return [(kind, m.group(0)) for kind, rx in FORMATS for m in rx.finditer(s) if m.group(0) not in self.keep]


_KEY = [b""]


def _label_key():
    if not _KEY[0]:
        _KEY[0] = access.kept_key("labels.key").encode("ascii")
    return _KEY[0]


def hashed(value, kind=""):
    """A label that says the same thing every time for the same secret, without giving anything of it away."""
    # With a random key that never leaves this installation: without it, a guessed password could be tried against the label.
    return "[hidden:%s]" % hmac.new(_label_key(), value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:10]
