"""The rename: old markers and headers still work, and nothing points at the old program."""
import json, os, subprocess, sys, unittest
import _setup
from shrike import paths
from shrike.repeater import body
from shrike.workspace import masking


class Names(unittest.TestCase):
    def test_home_can_be_chosen(self):
        self.assertEqual(paths.home(), os.path.abspath(os.environ["SHRIKE_HOME"]))

    def test_own_ports(self):
        self.assertNotEqual(paths.APP_PORT, 8777)          # so it never answers for the old program, or the other way round

    def test_old_binary_marker_is_still_understood(self):
        for name in ("Shrike", "Before"):          # the program had another name before
            self.assertTrue(body.KEEP.search("[[%s: hela innehållet, 12 byte, skickas som det var]]" % name))
        self.assertTrue(body.KEEP.search("[[Shrike: whole body, 12 bytes, sent as it was]]"))
        self.assertEqual(body.KEEP.search("[[Shrike: binary part 3, 12 bytes, sent as it was]]").groups(), ("3", "12"))

    def test_a_label_cannot_be_guessed_from_outside(self):
        import hashlib
        a = masking.hashed("abc"); self.assertEqual(a, masking.hashed("abc")); self.assertRegex(a, r"^\[hidden:[0-9a-f]{10}\]$")
        old, masking._KEY[0] = masking._KEY[0], b"another installation"
        try: self.assertNotEqual(masking.hashed("abc"), a)
        finally: masking._KEY[0] = old
        self.assertNotIn(a[8:18], hashlib.sha256(b"abc").hexdigest())

    def test_mcp_command(self):
        msg = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
        p = subprocess.run([sys.executable, "-m", "shrike", "mcp"], input=msg, capture_output=True, text=True, encoding="utf-8", env=paths.child_env(), timeout=30)
        self.assertEqual(json.loads(p.stdout)["result"]["serverInfo"]["name"], "shrike")



if __name__ == "__main__":
    unittest.main()
