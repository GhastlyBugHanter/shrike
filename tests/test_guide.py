"""The instructions: complete for the finished pages, and true to the result words and the buttons."""
import os
import re
import unittest

import _setup  # noqa: F401
from shrike import guide
from shrike.ab import runner

UI = os.path.join(guide.HERE, "ui")


class Guide(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(UI, "index.html"), encoding="utf-8") as f:
            self.page = f.read()

    def test_every_page_has_instructions(self):
        views = set(re.findall(r'<section id="view-(\w+)"', self.page)) | {"intercept", "rules"}
        self.assertEqual(set(guide.texts()), views)
        for name, g in guide.texts().items():
            self.assertTrue(g["title"] and g["what"] and g["know"] and all(p["steps"] for p in g["how"]), name)

    def test_every_verdict_is_explained(self):
        words = {w for w, _ in guide.texts()["accounts"]["words"]}
        self.assertEqual(words, {runner.HIT, runner.HELD, runner.LOOK, runner.VOID, runner.ERR, runner.SKIP, runner.OPEN, runner.UNSURE})

    def test_page_colours_know_every_verdict(self):
        with open(os.path.join(UI, "ab.js"), encoding="utf-8") as f:
            script = f.read()
        for w in (runner.HIT, runner.HELD, runner.LOOK, runner.VOID, runner.ERR, runner.SKIP, runner.OPEN, runner.UNSURE):
            self.assertIn('"%s": "v-' % w, script)

    def test_buttons_named_in_the_guide_exist(self):
        for name in ("Run test", "Save account", "Send at once", "Mark selection", "Save rules", "Test this program", "Read scripts", "Read files", "Read new traffic", "Mask logins", "Ready to report?",
                     "New file", "Start session", "Use result as text", "Start tunnel", "New address", "Use this answer", "Fetch from the platform", "Save a dated copy", "Move to archive"):
            self.assertIn(name, self.page); self.assertIn(name, guide.markdown())

    def test_the_program_is_in_english(self):
        # Stored words that older histories hold, and words the masking looks for in other languages.
        allowed = re.compile(r"listan är påslagen|ingen lista|hela innehållet|proxy-omkörd|proxy-ändrad|svar-ändrat|proxy-släppt|ingen inloggning|har funnits förut, inget försprång|\"förälder\": \"parent\"|\"samma fönster\": \"same window\"|\"okänd\": \"unknown\"|NYTT PROGRAM|ÅTERÖPPNAT|NYTT SCOPE|\[Beskrivning\]|\[Mål, översikt\]|\[Övrig information\]|\[Kända problem\]|utanför\) scope|binär del|\"låg\": \"low\"|A-Za-z0-9ÅÄÖåäö|for é\)|search for å|a-z0-9åäö")
        words = re.compile(r"[\"'>](?:[^\"'<>\n]*\s)?(?:inte|inget|inga|ingen|och|eller|anrop|anropet|svaret|programmet|redan|finns|välj|kunde|bara|avbrutet|bilder|skriv|kakan|kaka|anropsnummer)\b", re.I)
        for root, dirs, files in os.walk(guide.HERE):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", "fonts")]
            for f in files:
                if not f.endswith((".py", ".js", ".html", ".css", ".json")) or f == "masking.py":
                    continue
                with open(os.path.join(root, f), encoding="utf-8") as h:
                    for n, line in enumerate(h, 1):
                        rest = allowed.sub("", line)
                        self.assertIsNone(re.search("[åäöÅÄÖ]", rest) or words.search(rest), "%s:%d %s" % (f, n, line.strip()[:120]))

    def test_docs_match_the_program(self):
        path = os.path.join(guide.HERE, "..", "..", "docs", "GUIDE.md")
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read().replace("\r\n", "\n"), guide.markdown())


if __name__ == "__main__":
    unittest.main()
