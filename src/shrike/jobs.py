"""Work that takes a while, done in the background: start it, get an id, ask how it is going, stop it."""
import threading
import time

JOBS, KEEP = {}, 40
_lock = threading.Lock()
_seq = [0]


class Stopped(Exception):
    pass


class Job:
    def __init__(self, jid, kind):
        self.id, self.kind, self.started = jid, kind, time.time()
        self.running, self.stop, self.error, self.result = True, False, "", None
        self.step, self.done, self.total, self.ended = "", 0, 0, None

    def progress(self, step=None, done=None, total=None):
        self.step = self.step if step is None else step
        self.done = self.done if done is None else done
        self.total = self.total if total is None else total
        if self.stop:
            raise Stopped()

    def view(self, result=True):
        d = {k: getattr(self, k) for k in ("id", "kind", "running", "error", "step", "done", "total", "started", "ended")}
        if result:
            d["result"] = self.result
        return d


def start(kind, fn, single=True):
    """Runs fn(job) in a thread. single: refuse while another job of the same kind is running."""
    with _lock:
        if single and any(j.running and j.kind == kind for j in JOBS.values()):
            raise RuntimeError("A job like that is already running.")
        _seq[0] += 1
        job = JOBS[_seq[0]] = Job(_seq[0], kind)
        for old in [i for i, j in JOBS.items() if not j.running][:-KEEP]:
            del JOBS[old]

    def run():
        try:
            job.result = fn(job)
        except Stopped:
            job.error = "Stopped."
        except Exception as e:
            job.error = str(e) if isinstance(e, (ValueError, RuntimeError)) else "%s: %s" % (type(e).__name__, e)
        finally:
            job.running, job.ended = False, time.time()
    threading.Thread(target=run, daemon=True).start()
    return job


def get(jid):
    return JOBS.get(int(jid or 0))


def latest(kind):
    return next((j for j in sorted(JOBS.values(), key=lambda j: -j.id) if j.kind == kind), None)
