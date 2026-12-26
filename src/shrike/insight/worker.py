"""Reads new traffic in the background: passive checks, and the names in every new script (so the function list
opens at once). A process of its own at low priority, because reading a large script would otherwise make the proxy
stutter. Sends nothing. Ends by itself when Shrike does (its input closes)."""
import os
import sqlite3
import sys
import threading
import time

from ..proxy.history import History
from . import surface
from .passive import Passive


def scripts(h, limit=40):
    """Lists the names in scripts that have not been read. Returns how many it read."""
    h.db.execute(surface.CACHE)
    last = int(h.meta("scripts_read", "0") or 0)
    rows = h.db.execute("SELECT id, resp_hash FROM flows WHERE id>? AND status BETWEEN 200 AND 299 AND mime LIKE '%javascript%' AND resp_len>200 "
                        "ORDER BY id LIMIT ?", (last, limit)).fetchall()
    for r in rows:
        surface._names(h, r)
    top = rows[-1]["id"] if rows else h.db.execute("SELECT COALESCE(MAX(id),0) FROM flows").fetchone()[0]
    h.db.execute("INSERT OR REPLACE INTO hist_meta VALUES('scripts_read',?)", (str(top),))
    h.db.commit()
    return len(rows)


def step(h):
    """One helping of work. Returns True if there is more."""
    r = Passive(h).scan(None, limit=150)
    return bool(r["left"]) | (scripts(h) >= 40)


def main(path):
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), 0x00004000)   # below normal
    else:
        os.nice(10)

    def watch():
        try:
            while sys.stdin.buffer.read(1):
                pass
        finally:
            os._exit(0)
    threading.Thread(target=watch, daemon=True).start()
    while True:
        more = False
        try:
            h = History(path)
            try:
                more = step(h)
            finally:
                h.close()
        except sqlite3.Error:            # busy with a cleaning run: try again later
            time.sleep(20)
        time.sleep(0.5 if more else 30)


if __name__ == "__main__":
    main(sys.argv[1])
