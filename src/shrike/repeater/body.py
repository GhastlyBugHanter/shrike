"""Request bodies in an editable text box, without changing a byte you did not touch.

A text box turns CRLF into LF and cannot hold binary data. So a body is shown as text with markers where bytes
cannot be shown, and on sending each unchanged piece is taken from the recorded original. Form uploads
(multipart) are handled part by part: you can change a file name and still send the file as it was."""
import re

SHOW_MAX = 1024 * 1024
KEEP = re.compile(r"\[\[[A-Z][a-z]{3,9}: (?:(?:binary part|binär del) (\d+)|whole body|hela innehållet), (\d+) byte(?:s, sent as it was|, skickas som det var)\]\]")
BOUNDARY = re.compile(r'boundary="?([^";,\s]+)"?', re.I)


def content_type(headers):
    return next((v for k, v in headers or [] if k.lower() == "content-type"), "")


def _boundary(ctype):
    m = BOUNDARY.search(ctype or "") if (ctype or "").lower().startswith("multipart/") else None
    return m.group(1).encode("latin-1", "replace") if m else None


def _text(raw):
    """The bytes as text, or None when they would not survive the trip."""
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _lf(s):
    return s.replace("\r\n", "\n")


def _parts(raw, boundary):
    """[(head bytes, content bytes)] of a well-formed multipart body, else None."""
    mark = b"--" + boundary
    if not raw.startswith(mark + b"\r\n"):
        return None
    chunks = raw.split(b"\r\n" + mark)
    chunks[0] = chunks[0][len(mark):]
    if not chunks[-1].startswith(b"--"):
        return None
    out = []
    for c in chunks[:-1]:
        head, sep, content = c.partition(b"\r\n\r\n")
        if not c.startswith(b"\r\n") or not sep:
            return None
        out.append((head[2:], content))
    return out, chunks[-1][2:]


def to_text(raw, ctype=""):
    raw = bytes(raw or b"")
    if not raw:
        return ""
    b = _boundary(ctype)
    got = _parts(raw, b) if b else None
    if got:
        out = []
        for i, (head, content) in enumerate(got[0], 1):
            t = _text(content) if len(content) <= SHOW_MAX else None
            out.append("--%s\n%s\n\n%s\n" % (b.decode("latin-1"), _lf(head.decode("utf-8", "replace")),
                                              _lf(t) if t is not None else "[[Shrike: binary part %d, %d bytes, sent as it was]]" % (i, len(content))))
        return "".join(out) + "--%s--%s" % (b.decode("latin-1"), _lf(got[1].decode("utf-8", "replace")))
    t = _text(raw) if len(raw) <= SHOW_MAX else None
    return t if t is not None else "[[Shrike: whole body, %d bytes, sent as it was]]" % len(raw)


def to_bytes(text, ctype="", original=b"", true_len=None):
    """The bytes to send for what stands in the text box. original: the recorded body it came from, if any."""
    original = bytes(original or b"")
    kept = KEEP.search(text)
    if kept and not original:
        raise ValueError("The request points to a saved body that no longer exists. Open the request from the history again.")
    if original and _lf(text) == _lf(to_text(original, ctype)):
        if true_len is not None and true_len > len(original):
            raise ValueError("The saved body was cut short (%d of %d bytes), so the request cannot be sent as it was." % (len(original), true_len))
        return original
    b = _boundary(ctype)
    if b and _lf(text).startswith("--" + b.decode("latin-1") + "\n"):
        return _multipart(text, b, original, ctype)
    if kept:
        if text.strip() != kept.group(0):
            raise ValueError("Binary content cannot be edited as text here. Leave the [[Shrike: ...]] line on its own, or replace it completely.")
        return original
    # CRLF text that came back from a text box: put its line ends back if every one of them was CRLF
    if original and "\r" not in text and b"\r\n" in original and original.count(b"\n") == original.count(b"\r\n"):
        text = text.replace("\n", "\r\n")
    return text.encode("utf-8")


def _multipart(text, b, original, ctype):
    old = _parts(original, _boundary(ctype) or b) if original else None
    if original and not old:           # the boundary was edited: read the original with its own
        m = re.match(rb"--([^\r\n]+)\r\n", original)
        old = _parts(original, m.group(1)) if m else None
    old = old[0] if old else []
    mark = "--" + b.decode("latin-1")
    typed = _lf(text) if "\r\n" not in text else None
    if typed is None:                  # already written with real line ends: send as it stands
        out = text.encode("utf-8")
        for m in KEEP.finditer(text):
            out = out.replace(m.group(0).encode("utf-8"), _old(old, m))
        return out
    chunks = ("\n" + typed).split("\n" + mark)
    if chunks[0] or len(chunks) < 2 or not chunks[-1].startswith("--"):
        raise ValueError("The parts of the form cannot be read. Each part must start with %s and the last line must be %s--." % (mark, mark))
    out = []
    for i, c in enumerate(chunks[1:-1]):
        head, sep, content = c.partition("\n\n")
        if not c.startswith("\n") or not sep:
            raise ValueError("Part %d of the form has no empty line between its headers and its content." % (i + 1))
        m = KEEP.fullmatch(content.strip())
        if m:
            data = _old(old, m)
        else:
            same = next((o for _, o in ([old[i]] if i < len(old) else []) + old if _text(o) is not None and _lf(_text(o)) == content), None)
            data = same if same is not None else content.encode("utf-8")
        out.append(mark.encode("latin-1") + b"\r\n" + head[1:].replace("\n", "\r\n").encode("utf-8") + b"\r\n\r\n" + data + b"\r\n")
    return b"".join(out) + mark.encode("latin-1") + b"--" + chunks[-1][2:].replace("\n", "\r\n").encode("utf-8")


def _old(old, m):
    n = int(m.group(1) or 0)
    if not 1 <= n <= len(old) or len(old[n - 1][1]) != int(m.group(2)):
        raise ValueError("The saved binary part %d is not in the original." % n)
    return old[n - 1][1]
