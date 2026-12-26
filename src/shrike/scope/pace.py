"""One request pace for everything that reaches a target: the test browser, every tool and every Shrike session.

Each program (or host, if the program's limit is per host) has one line in a small shared file: the earliest
time the next request may go. Whoever wants to send takes the next slot from there, so two tools, or two
sessions on the same program, can never add up to more than the limit. If the file cannot be read or written,
nothing goes until it can."""
import asyncio
import os
import sqlite3
import threading
import time

MARGIN = 1.15         # slower than the limit: a request may leave 0.15 seconds unevenly without putting one too many in a second
LEAD = 0.08           # a slot is booked this long before it starts, so the time the booking itself takes does not move it
SOONEST = 0.02        # and a slot nobody waited for starts this long after it is booked, for the same reason
MAX_AHEAD = 120.0     # a stored time further ahead than this is a clock change, not a queue


class Pacer:
    """path=None keeps the times in memory (one process, used by tests and tools without a data folder)."""

    def __init__(self, path=None):
        self.path, self._mem = path, {}
        self._guard = threading.Lock()
        self._locals = threading.local()
        self._queues, self._aqueues = {}, {}

    def _db(self):
        db = getattr(self._locals, "db", None)
        if db is None:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            db = sqlite3.connect(self.path, timeout=2, isolation_level=None)
            db.execute("PRAGMA synchronous=OFF")
            db.execute("CREATE TABLE IF NOT EXISTS pace(k TEXT PRIMARY KEY, due REAL)")
            self._locals.db = db
        return db

    def _book(self, key, plan):
        """plan(due, now) -> (new due or None, answer), done as one step across threads and processes."""
        with self._guard:
            if not self.path:
                now = time.time()
                due = self._mem.get(key, 0.0)
                new, answer = plan(due if due <= now + MAX_AHEAD else 0.0, now)
                if new is not None:
                    self._mem[key] = new
                return answer
            db = self._db()
            db.execute("BEGIN IMMEDIATE")
            try:
                r = db.execute("SELECT due FROM pace WHERE k=?", (key,)).fetchone()
                now = time.time()
                new, answer = plan(r[0] if r and r[0] <= now + MAX_AHEAD else 0.0, now)
                if new is not None:
                    db.execute("INSERT OR REPLACE INTO pace VALUES(?,?)", (key, new))
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
        return answer

    def take(self, key, rate):
        """Books the next slot if it is near. Returns (when it starts, or None if nothing was booked, seconds to wait)."""
        gap = MARGIN / max(float(rate), 0.1)

        def plan(due, now):
            if due > now + LEAD:
                return None, (None, due - now - LEAD)
            start = max(due, now + SOONEST)
            return start + gap, (start, start - now)
        return self._book(key, plan)

    def sent(self, key, rate, count=1):
        """The request really left now, after a slow connection perhaps: what comes next counts from here."""
        gap = MARGIN / max(float(rate), 0.1)
        try:
            self._book(key, lambda due, now: (max(due, now + gap * count), None))
        except sqlite3.OperationalError:
            pass                                       # its slot is booked anyway

    def _reserve(self, key, rate, count):
        """Books a burst and returns when it may start: a full second after the request before it, so that no
        second ever holds more than the limit."""
        gap = MARGIN / max(float(rate), 0.1)

        def plan(due, now):
            start = max(due + max(0.0, 1.0 - gap), now + SOONEST)
            return start + gap * count, start
        return self._book(key, plan)

    def wait(self, key, rate, count=1, stop=None):
        """Blocks a tool's thread until its slot. Returns False if stop() said so first: then nothing may be sent."""
        with self._guard:
            q = self._queues.setdefault(key, threading.Lock())
        stop = stop or (lambda: False)
        with q:
            start = None
            while True:
                if stop():
                    return False
                try:
                    if start is None and count == 1:
                        start, left = self.take(key, rate)
                    elif start is None:
                        start = self._reserve(key, rate, count)
                    if start is not None:
                        left = start - time.time()
                except sqlite3.OperationalError:       # another process is writing: ask again, never send unpaced
                    left = 0.1
                if left <= 0:
                    return not stop()
                time.sleep(min(left, 0.25))

    async def wait_async(self, key, rate, stop=None):
        """The same for the proxy. The file is read in a thread, so its other traffic is never held up."""
        loop = asyncio.get_running_loop()
        q = self._aqueues.setdefault((id(loop), key), asyncio.Lock())
        stop = stop or (lambda: False)
        async with q:
            start = None
            while True:
                if stop():
                    return False
                try:
                    if start is None:
                        start, left = await loop.run_in_executor(None, self.take, key, rate)
                    if start is not None:
                        left = start - time.time()
                except sqlite3.OperationalError:
                    left = 0.1
                if left <= 0:
                    return not stop()
                await asyncio.sleep(min(left, 0.25))
