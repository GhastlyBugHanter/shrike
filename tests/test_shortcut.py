import os, subprocess, sys, tempfile, unittest
from unittest import mock
import _setup  # noqa: F401
from shrike import paths, shortcut


class Shortcut(unittest.TestCase):
    def test_command(self):
        exe, args = shortcut.command(); self.assertTrue(os.path.isfile(exe)); self.assertEqual(args, ["-m", "shrike", "--home", paths.home()])      # the tests use another folder than usual
        with tempfile.TemporaryDirectory() as d:
            own = os.path.join(d, "my start.pyw"); open(own, "w").close()
            with mock.patch.dict(os.environ, SHRIKE_LAUNCHER=own): self.assertEqual(shortcut.command()[1], [own])
            with mock.patch.dict(os.environ, SHRIKE_LAUNCHER=own + "x"): self.assertEqual(shortcut.command()[1][0], "-m")

    def test_the_icon(self):
        with open(os.path.join(paths.PACKAGE, "ui", "shrike.ico"), "rb") as f: self.assertEqual(f.read(4), b"\0\0\1\0")
        self.assertTrue(os.path.isfile(shortcut.ICON))

    def test_what_windows_answers_is_read(self):
        from shrike import background
        said = subprocess.CompletedProcess([], 0, "\ufeffD:\\Åsa\\Desktop\\Shrike.lnk\r\nD:\\x\\Programs\\Shrike.lnk\r\n", "")
        with mock.patch.object(background.subprocess, "run", return_value=said):
            self.assertEqual(background._powershell("x").splitlines(), ["D:\\Åsa\\Desktop\\Shrike.lnk", "D:\\x\\Programs\\Shrike.lnk"])
        with mock.patch.object(background.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "Access is denied.\nmore")):
            with self.assertRaisesRegex(RuntimeError, "Access is denied"): background._powershell("x")

    @unittest.skipUnless(os.name == "nt", "Windows")
    def test_on_windows(self):
        with tempfile.TemporaryDirectory() as d:
            where = shortcut._MAKE.replace("[Environment]::GetFolderPath($place)", "$env:SHRIKE_LINK_TEST").replace("'Desktop', 'Programs'", "'Desktop'")
            with mock.patch.object(shortcut, "_MAKE", where), mock.patch.dict(os.environ, SHRIKE_LINK_TEST=d):
                made = shortcut.make()
            self.assertEqual(len(made), 1); self.assertTrue(os.path.isfile(made[0])); self.assertEqual(shortcut.have(), made)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux")
    def test_on_linux(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, XDG_DATA_HOME=d):
            made = shortcut.make(); self.assertEqual(shortcut.have(), made)
            with open(made[0]) as f: text = f.read()
        self.assertIn('"-m" "shrike"', text); self.assertIn("Terminal=false", text); self.assertEqual(shortcut.have(), [])

    def test_home_can_be_given_on_the_command_line(self):
        env = {k: v for k, v in os.environ.items() if k != "SHRIKE_HOME"}; env["PYTHONPATH"] = paths.SOURCE
        code = "import sys, runpy, os; sys.argv = ['shrike', '--home', sys.argv[1], '--help']\ntry: runpy.run_module('shrike', run_name='__main__')\nexcept SystemExit: pass\nfrom shrike import paths; print(); print(paths.home())"
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            got = subprocess.run([sys.executable, "-c", code, d], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(os.path.normcase(got.stdout.strip().splitlines()[-1]), os.path.normcase(os.path.abspath(d)), got.stderr)


if __name__ == "__main__":
    unittest.main()
