"""An icon on the desktop and in the Start menu (Windows) or the program menu (Linux). It starts Shrike without a console
window. Only made when you ask for it: the button Add shortcut, or the command  shrike shortcut."""
import json
import os
import subprocess
import sys

from . import background, paths

ICON = os.path.join(paths.PACKAGE, "ui", "shrike.ico" if os.name == "nt" else "logo.png")
MADE = os.path.join(paths.home(), "data", "shortcut.json")
_MAKE = """$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
$shell = New-Object -ComObject WScript.Shell
foreach ($place in 'Desktop', 'Programs') {
  $file = Join-Path ([Environment]::GetFolderPath($place)) 'Shrike.lnk'
  $link = $shell.CreateShortcut($file)
  $link.TargetPath = $env:SHRIKE_LINK_EXE
  $link.Arguments = $env:SHRIKE_LINK_ARGS
  $link.WorkingDirectory = $env:SHRIKE_LINK_DIR
  $link.IconLocation = $env:SHRIKE_LINK_ICON + ',0'
  $link.Description = 'Shrike, a bug bounty workbench'
  $link.Save()
  Write-Output $file
}"""


def supported():
    return os.name == "nt" or sys.platform.startswith("linux")


def command():
    """(program, its arguments). SHRIKE_LAUNCHER is for those who start Shrike with a script of their own."""
    from .instances import _python
    exe, own = _python(), os.environ.get("SHRIKE_LAUNCHER", "").strip()
    if own and os.path.isfile(own):
        return exe, [os.path.abspath(own)]
    return exe, ["-m", "shrike"] + (["--home", paths.home()] if os.path.normcase(paths.home()) != os.path.normcase(paths.usual_home()) else [])


def _desktop_entry(exe, args):
    quote = lambda s: '"' + "".join("\\" + c if c in '"`$\\' else c for c in s).replace("%", "%%") + '"'
    return "\n".join(["[Desktop Entry]", "Type=Application", "Name=Shrike", "Comment=A bug bounty workbench", "Exec=" + " ".join(map(quote, [exe] + args)),
                      "Path=" + paths.SOURCE, "Icon=" + ICON, "Terminal=false", "Categories=Development;Security;", ""])


def make():
    """Makes or renews the shortcuts and returns their paths. Raises RuntimeError with something to show the user."""
    if not supported():
        raise RuntimeError("Shrike can make shortcuts on Windows and Linux. On macOS, start it with the command shrike.")
    exe, args = command()
    if any(c in x for x in [exe] + args for c in '"\r\n'):
        raise RuntimeError("The path to Shrike has a quotation mark or a line break in it, so no shortcut can be made.")
    if os.name == "nt":
        said = background._powershell(_MAKE, SHRIKE_LINK_EXE=exe, SHRIKE_LINK_ARGS=subprocess.list2cmdline(args), SHRIKE_LINK_DIR=paths.SOURCE, SHRIKE_LINK_ICON=ICON)
        made = [x.strip() for x in (said or "").splitlines() if x.strip().lower().endswith(".lnk")]
    else:
        folder = os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share"), "applications")
        os.makedirs(folder, exist_ok=True)
        made = [os.path.join(folder, "shrike.desktop")]
        with open(made[0], "w", encoding="utf-8") as f:
            f.write(_desktop_entry(exe, args))
    if not made:
        raise RuntimeError("The shortcut could not be made.")
    os.makedirs(os.path.dirname(MADE), exist_ok=True)
    with open(MADE, "w", encoding="utf-8") as f:
        json.dump(made, f, ensure_ascii=False)
    return made


def have():
    """The shortcuts that were made and still exist."""
    try:
        with open(MADE, encoding="utf-8") as f:
            return [x for x in json.load(f) if isinstance(x, str) and os.path.isfile(x)]
    except (OSError, ValueError):
        return []


def tell(text):
    """A message for someone who started Shrike from an icon and has no window to read it in."""
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, text, "Shrike", 0x40)
        except (OSError, AttributeError):
            pass
