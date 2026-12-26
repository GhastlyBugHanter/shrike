"""Radar and code watching while Shrike is closed: one scheduled task in Windows, for your own user, without admin rights.

Every fifth minute Windows starts "shrike background run". It does one radar round, looks at watched targets that are due
and ends. While Shrike is open it does the rounds itself, and the task ends at once."""
import json
import os
import subprocess
import sys
import time

from . import paths

TASK = "Shrike background"
SAID = os.path.join(paths.home(), "data", "background.json")
_ON = """$ErrorActionPreference = 'Stop'
$a = New-ScheduledTaskAction -Execute $env:SHRIKE_BG_EXE -Argument $env:SHRIKE_BG_ARGS -WorkingDirectory $env:SHRIKE_BG_DIR
$t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
Register-ScheduledTask -TaskName $env:SHRIKE_BG_TASK -Action $a -Trigger $t -Settings $s -Description 'Scope radar and code watching for Shrike' -Force | Out-Null"""
_OFF = """$ErrorActionPreference = 'Stop'
if (Get-ScheduledTask -TaskName $env:SHRIKE_BG_TASK -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $env:SHRIKE_BG_TASK -Confirm:$false }"""


def _hidden():
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _powershell(script, **extra):
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], env=dict(os.environ, SHRIKE_BG_TASK=TASK, **extra),
                       capture_output=True, encoding="utf-8", errors="replace", timeout=60, creationflags=_hidden())
    if r.returncode:
        raise RuntimeError("Windows did not accept it: " + (r.stderr.strip().splitlines() or ["no reason given"])[0][:200])
    return r.stdout.lstrip("\ufeff")


def supported():
    return os.name == "nt"


def is_on():
    if not supported():
        return False
    try:
        return subprocess.run(["schtasks", "/query", "/tn", TASK], capture_output=True, timeout=20, creationflags=_hidden()).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _command():
    exe = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    home = paths.home()
    if '"' in home:
        raise RuntimeError("The data folder has a quotation mark in its name.")
    return {"SHRIKE_BG_EXE": exe if os.path.isfile(exe) else sys.executable, "SHRIKE_BG_DIR": paths.SOURCE,
            "SHRIKE_BG_ARGS": '-s -m shrike background run --home "%s"' % home.rstrip("\\")}


def turn(on):
    if not supported():
        raise RuntimeError("Shrike can only set this up on Windows. On Linux or macOS, let cron run: shrike background run")
    _powershell(_ON, **_command()) if on else _powershell(_OFF)
    return is_on()


def last():
    try:
        with open(SAID, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def run():
    from . import instances, net
    from .insight import builds
    from .radar import service
    from .radar.sources import Http
    from .radar.store import Store
    paths.close_folder()
    cfg, did, found = service.load_config(), [], 0
    net.ALLOW_LOCAL[0] = cfg.getboolean("proxy", "local_targets", fallback=False)
    if instances.hold(os.path.join(service.SHARED, "radar.lock")):
        try:
            store = Store(service.DB)
            try:
                with service.ROUND:
                    found = len(service.cycle(cfg, store, Http()))
            finally:
                store.close()
            did.append("radar")
        except Exception as e:
            service.log("error: the radar round was interrupted: %s" % e)
    seen = builds.rounds(tell=lambda t, m: service.send(cfg, t, m))
    if seen:
        did.append("code: " + ", ".join(seen))
    if did:
        with open(SAID + ".tmp", "w", encoding="utf-8") as f:
            json.dump({"at": time.time(), "did": did, "found": found}, f)
        os.replace(SAID + ".tmp", SAID)
    return did


def main(argv):
    what = argv[0] if argv else "status"
    if what == "run":
        print("Done: " + (", ".join(run()) or "nothing was due, or Shrike is open and does it itself."))
    elif what in ("on", "off"):
        try:
            print("The background job is %s." % ("on" if turn(what == "on") else "off"))
        except RuntimeError as e:
            print(e)
            return 1
    else:
        at = last().get("at")
        print("The background job is %s.%s" % ("on" if is_on() else "off", " Last round: %s." % time.strftime("%Y-%m-%d %H:%M", time.localtime(at)) if at else ""))
    return 0
