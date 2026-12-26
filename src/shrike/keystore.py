"""API tokens in config.ini are kept encrypted on Windows, locked to your Windows account (DPAPI).

A copy of the file is then useless on another computer or for another user. It does not stop a program that already runs
as you. On Linux and macOS there is no such lock without extra software, so there only your user can open the folder."""
import base64
import os
import re

MARK = "windows-account:"
NAMES = {("hackerone", "token"), ("intigriti", "token")}
_SALT = b"shrike config token"


def _dpapi(data, seal):
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("n", wintypes.DWORD), ("p", ctypes.POINTER(ctypes.c_char))]

    def blob(raw):
        buf = ctypes.create_string_buffer(raw, len(raw))
        return Blob(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes, kernel.LocalFree.restype = [ctypes.c_void_p], ctypes.c_void_p
    fn = crypt.CryptProtectData if seal else crypt.CryptUnprotectData
    fn.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    fn.restype = wintypes.BOOL
    (src, _a), (salt, _b), out = blob(data), blob(_SALT), Blob()          # _a and _b keep the memory alive during the call
    if not fn(ctypes.byref(src), None, ctypes.byref(salt), None, None, 1, ctypes.byref(out)):       # 1: never show a window
        raise OSError("Windows could not %s the token (error %d)." % ("encrypt" if seal else "decrypt", ctypes.get_last_error()))
    try:
        return ctypes.string_at(out.p, out.n)
    finally:
        kernel.LocalFree(ctypes.cast(out.p, ctypes.c_void_p))


BACKEND = [_dpapi if os.name == "nt" else None]


def reveal(value):
    """The token in clear. '' when it was encrypted for another account or computer."""
    if not value.startswith(MARK):
        return value
    try:
        return BACKEND[0](base64.b64decode(value[len(MARK):]), False).decode("utf-8")
    except Exception:
        return ""


def seal(value):
    return MARK + base64.b64encode(BACKEND[0](value.encode("utf-8"), True)).decode("ascii")


def seal_file(path):
    """Encrypts the tokens that stand in clear text. Every other line stays as it is. Returns how many were changed."""
    if not BACKEND[0] or not os.path.isfile(path):
        return 0
    with open(path, encoding="utf-8-sig", newline="") as f:
        lines = f.read().splitlines(keepends=True)
    part, n = "", 0
    for i, line in enumerate(lines):
        head = re.match(r"\s*\[([^\]]+)\]", line)
        if head:
            part = head.group(1).strip().lower()
            continue
        m = re.match(r"(\s*([A-Za-z_]+)\s*[=:]\s*)(\S.*?)(\s*)$", line, re.S)
        if m and (part, m.group(2).lower()) in NAMES and not m.group(3).startswith(MARK):
            new = seal(m.group(3))
            if reveal(new) != m.group(3):
                raise OSError("The encrypted token could not be read back, so config.ini was not changed.")
            lines[i], n = m.group(1) + new + m.group(4), n + 1
    if n:
        with open(path + ".tmp", "w", encoding="utf-8", newline="") as f:
            f.write("".join(lines))
        os.replace(path + ".tmp", path)
    return n
