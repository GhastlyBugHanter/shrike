"""Scope radar.  python -m shrike.radar once | loop | test-notice | status | export PLATFORM PROGRAM

once and loop use the same lock as the app, so only one of them reads the lists at a time. Windows starts "once"
every five minutes (radar-autostart.bat); while Shrike is open it does the rounds itself and "once" ends at once."""
import argparse
import os
import sys
import time

from .. import instances
from .core import export_scope
from .service import DB, SHARED, ROUND, cycle, load_config, log, notify
from .sources import Http
from .store import Store


LOCK = os.path.join(SHARED, "radar.lock")


def main():
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="python -m shrike.radar", description=__doc__)
    ap.add_argument("command", choices=["once", "loop", "test-notice", "test-notis", "status", "export"])
    ap.add_argument("args", nargs="*")
    a = ap.parse_args()
    os.makedirs(SHARED, exist_ok=True)
    cfg = load_config()
    store = Store(DB)
    http = Http()

    if a.command in ("test-notice", "test-notis"):
        ok = notify(cfg, "Shrike radar", "Test notice: the radar reaches your phone.")
        print("Sent." if ok else "No ntfy topic is set in config.ini.")
    elif a.command == "status":
        for r in store.db.execute("SELECT platform, COUNT(*) n, SUM(open) o FROM programs GROUP BY platform"):
            print("%-10s %4d programs, %4d open" % (r["platform"], r["n"], r["o"] or 0))
        for r in store.db.execute("SELECT ts, text FROM events ORDER BY ts DESC LIMIT 15"):
            print(time.strftime("%m-%d %H:%M", time.localtime(r["ts"])), r["text"])
    elif a.command == "export":
        if len(a.args) != 2:
            ap.error("export PLATFORM PROGRAM")
        print(export_scope(store, a.args[0], a.args[1], os.path.join(SHARED, "scopes")) or "Unknown program.")
    elif a.command == "once":
        if not instances.hold(LOCK):
            print("Shrike is already running the radar.")
            return
        try:
            with ROUND:
                n = len(cycle(cfg, store, http))
        except Exception as e:
            log("error: the radar round was interrupted: %s" % e)
            raise SystemExit(1)
        if n:
            log("done: %d events" % n)
    else:
        mins = max(cfg["radar"].getfloat("interval_minutes"), 2)
        log("the radar is running, every %g minutes (Ctrl+C stops it)" % mins)
        try:
            while True:
                if not instances.hold(LOCK):
                    time.sleep(30)
                    continue
                with ROUND:
                    cycle(cfg, store, http)
                time.sleep(mins * 60)
        except KeyboardInterrupt:
            log("stopped")


if __name__ == "__main__":
    main()
