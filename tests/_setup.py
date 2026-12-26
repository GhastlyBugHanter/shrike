"""Shared by every test file: finds the code in src, and gives the tests a folder of their own so no real data is touched."""
import atexit
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
os.environ["SHRIKE_HOME"] = tempfile.mkdtemp(prefix="shrike-test-")
os.environ.pop("SHRIKE_INSTANCE", None)
from shrike import net  # noqa: E402
net.ALLOW_LOCAL[0] = True              # the test servers are on this computer
atexit.register(shutil.rmtree, os.environ["SHRIKE_HOME"], ignore_errors=True)
