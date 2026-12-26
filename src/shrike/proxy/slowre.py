"""Search and replace with a time limit.

Python cannot stop a pattern that has begun, and a badly written one can take hours on the wrong text. So your own
patterns run in a small process beside the proxy, which is stopped when the time is up. Run as a file, this is that process."""
import json
import os
import re
import subprocess
import sys
import threading

LIMIT = 1.5
_proc, _lock = [None], threading.Lock()


class TooSlow(Exception):
    pass


def _start():
    exe = sys.executable
    if os.path.basename(exe).lower() == "pythonw.exe" and os.path.isfile(os.path.join(os.path.dirname(exe), "python.exe")):
        exe = os.path.join(os.path.dirname(exe), "python.exe")
    return subprocess.Popen([exe, "-I", os.path.abspath(__file__)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)


def stop():
    p, _proc[0] = _proc[0], None
    if p:
        p.kill()
        p.wait()
        p.stdin.close()
        p.stdout.close()


def subn(pattern, replace, texts, limit=None):
    """[(new text, how many)] for each text. Raises TooSlow, or ValueError for a replacement that cannot be used."""
    with _lock:
        fresh = _proc[0] is None or _proc[0].poll() is not None
        if fresh:
            stop()
            _proc[0] = _start()
        p, late = _proc[0], []
        timer = threading.Timer((limit or LIMIT) + (5 if fresh else 0), lambda: (late.append(1), p.kill()))     # it needs a moment to start
        timer.start()
        try:
            p.stdin.write(json.dumps([pattern, replace, texts]).encode("utf-8") + b"\n")
            p.stdin.flush()
            line = p.stdout.readline()
        except OSError:
            line = b""
        finally:
            timer.cancel()
        if not line:
            stop()
            raise TooSlow("time" if late else "stopped")
        got = json.loads(line)
        if isinstance(got, str):
            raise ValueError(got)
        return [tuple(x) for x in got]


def _serve():
    for line in sys.stdin.buffer:
        try:
            pattern, replace, texts = json.loads(line)
            rx = re.compile(pattern)
            out = [rx.subn(replace, t) for t in texts]
        except (re.error, IndexError, ValueError, OverflowError) as e:
            out = str(e) or "error"
        sys.stdout.buffer.write(json.dumps(out).encode("utf-8") + b"\n")
        sys.stdout.buffer.flush()


if __name__ == "__main__":
    _serve()
