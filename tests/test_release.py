"""What may be published. Fails if anything other than program files is in the folders that go to GitHub and PyPI.

A private list of words (targets, names) can be kept in userdata/private-words.txt, one per line. That file is never
published. When it exists, no published file may contain any of them."""
import configparser
import getpass
import os
import re
import socket
import tomllib
import unittest

import _setup  # noqa: F401
from shrike import keystore

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FOLDERS, FILES = ("src", "tests", "docs", ".github"), ("LICENSE", "CONTRIBUTING.md", "README.md", "CHANGELOG.md", "SECURITY.md", "pyproject.toml", ".gitignore")
KINDS = {".py", ".js", ".css", ".html", ".json", ".md", ".svg", ".png", ".gif", ".ico", ".woff2", ".txt", ".toml", ".yml", ""}
SECRET = re.compile(r"sk-(?:ant|proj|or)-[\w-]{20}|github_pat_\w{20}|xox[abpr]-[\w-]{10}|AIza[\w-]{30}|AKIA(?!IOSFODNN7EXAMPLE|ABCDEFGHIJKLMNOP)[A-Z0-9]{16}|(?:hf|glpat|npm|pypi)[_-][\w-]{30}|-----BEGIN [A-Z ]*PRIVATE KEY|C:\\+Users\\+\w|/home/(?!claude\b)\w+/|\bgh[pousr]_[A-Za-z0-9]{30}|ntfy\.sh/\w{6}")


EMAIL = re.compile(r"[\w.+-]+@((?:[\w-]+\.)+[a-z]{2,})\b", re.I)
MADE_UP = {"example.com", "example.org", "x.com", "b.com", "b.se"}          # domains the tests use
COMMON = {"root", "user", "admin", "administrator", "runner", "home", "owner", "test"}


def author():
    """The name the program is published under. It is public on purpose, in the licence lines."""
    with open(os.path.join(TOP, "pyproject.toml"), "rb") as f:
        return {a["name"].lower() for a in tomllib.load(f)["project"]["authors"]}


def own_values():
    """What this computer and these settings would give away. Only looked up where the private word list exists."""
    out = {getpass.getuser(), socket.gethostname(), os.path.basename(os.path.expanduser("~"))}
    cfg = configparser.ConfigParser(interpolation=None, strict=False)
    cfg.read(os.path.join(TOP, "userdata", "config.ini"), encoding="utf-8")
    for part in cfg.sections():
        out |= {keystore.reveal(v) for k, v in cfg[part].items() if re.search(r"token|username|topic$|key|secret|password|marker", k)}
    return {v.strip().lower() for v in out if len(v.strip()) >= 4 and v.strip().lower() not in COMMON | author()}


def published():
    for name in FILES:
        if os.path.exists(os.path.join(TOP, name)):
            yield os.path.join(TOP, name)
    for folder in FOLDERS:
        for root, dirs, files in os.walk(os.path.join(TOP, folder)):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for f in files:
                if not f.endswith(".pyc"):
                    yield os.path.join(root, f)


class Release(unittest.TestCase):
    def test_only_program_files(self):
        for path in published():
            self.assertIn(os.path.splitext(path)[1] if not os.path.basename(path).startswith(".") else "", KINDS, path)
            self.assertLess(os.path.getsize(path), 1_000_000, path)

    def test_no_secrets_or_private_words(self):
        words, mine = [], os.path.join(TOP, "userdata", "private-words.txt")
        own = own_values() if os.path.exists(mine) else set()
        if os.path.exists(mine):
            with open(mine, encoding="utf-8-sig") as f:
                words = [w.strip().lower() for w in f if w.strip() and not w.startswith("#") and w.strip().lower() not in author()]
        for path in published():
            if os.path.splitext(path)[1] in (".png", ".gif", ".ico", ".woff2") or path == os.path.abspath(__file__):
                continue
            with open(path, encoding="utf-8") as f:
                text = f.read()
            self.assertIsNone(SECRET.search(text), path)
            for w in words:
                self.assertNotIn(w, text.lower(), path)
            for v in own:                # the value itself is never printed
                self.assertIsNone(re.search(r"(?<![a-z0-9])" + re.escape(v) + r"(?![a-z0-9])", text.lower()), "%s holds a setting or name from this computer" % path)
            for m in EMAIL.finditer(text):
                self.assertIn(".".join(m.group(1).lower().split(".")[-2:]), MADE_UP, "%s holds an e-mail address" % path)

    def test_pictures_hold_no_hidden_text(self):
        for path in published():
            if path.endswith(".png"):
                with open(path, "rb") as f:
                    raw = f.read()
                at, kinds = 8, set()
                while at < len(raw):
                    kinds.add(raw[at + 4:at + 8])
                    at += 12 + int.from_bytes(raw[at:at + 4], "big")
                self.assertEqual(at, len(raw), path)          # and nothing after the picture
                self.assertLessEqual(kinds, {b"IHDR", b"PLTE", b"tRNS", b"bKGD", b"IDAT", b"IEND", b"caBX"}, path)      # caBX only says which tool made the picture

    def test_everything_else_is_kept_out(self):
        with open(os.path.join(TOP, ".gitignore"), encoding="utf-8") as f:
            rules = [x.strip() for x in f if x.strip() and not x.startswith("#")]
        self.assertEqual(rules[0], "/*")          # nothing is published unless it is named here
        self.assertEqual({r.strip("!/") for r in rules if r.startswith("!")}, set(FOLDERS) | set(FILES))


if __name__ == "__main__":
    unittest.main()
