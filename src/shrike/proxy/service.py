"""Runs the proxy inside Shrike and opens the test browser that sends its traffic through it."""
import asyncio
import base64
import hashlib
import json
import logging
import logging.handlers
import os
import re
import socket
import subprocess
import threading
import time

from .. import instances
from ..radar.service import DATA, SHARED
from ..scope.gate import Gate, marker_header
from ..workspace.store import GENERAL, program_key
from .history import History, Writer
from .domwatch import Settings as DomSettings
from .intercept import Intercept
from .rules import Rules

HISTORY_DB = os.path.join(DATA, "history.sqlite")
CONFDIR = os.path.join(SHARED, "mitmproxy")          # the proxy's own certificate lives here
PROFILE = os.path.join(DATA, "browser-profile")    # the test browser's separate profile
LOGFILE = os.path.join(DATA, "proxy.log")
os.makedirs(DATA, exist_ok=True)
GATE = Gate(os.path.join(DATA, "scope.json"), os.path.join(SHARED, "pace.sqlite"))   # shared by the proxy and every tool
DOM = DomSettings(os.path.join(DATA, "domwatch.json"))   # DOM-spion: off until switched on in the app
INTERCEPT = Intercept(os.path.join(DATA, "intercept.json"))   # stop and edit: always off at start
RULES = Rules(os.path.join(DATA, "rules.json"))   # match-and-replace rules, in-scope hosts only
STATE = {"on": False, "host": "127.0.0.1", "port": 9778, "error": "", "marker": "", "stopped": False, "started": 0.0}
_listen = {"ts": 0.0, "ok": False}
_CFG = {"cfg": None}
WRITER = [None]


def program():
    """The label every recorded request gets."""
    return program_key(GATE.d["active"]) if GATE.defined() and GATE.d.get("active") else GENERAL


# Every test-browser profile has a proxy port of its own, so which window sent a request is known, not guessed.
PORTS_FILE = os.path.join(DATA, "profile_ports.json")
PROFILE_PORT_BASE = 19800      # + 20 per session number
_ports_lock = threading.Lock()


_ports = [None]          # read once: this process is the only one that writes the file
_open_ports = set()      # the ones mitmproxy has been told to listen on


def profile_ports():
    if _ports[0] is None:
        try:
            with open(PORTS_FILE, encoding="utf-8") as f:
                _ports[0] = {k: int(v) for k, v in json.load(f).items()}
        except (OSError, ValueError, AttributeError, TypeError):
            _ports[0] = {}
    return _ports[0]


def _free(port):
    """Can the proxy listen here? One occupied port would otherwise stop all of mitmproxy."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((STATE["host"], port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def port_for(profile):
    """The profile's own port; the ordinary one for the default profile, or when all twenty are taken."""
    if not profile:
        return STATE["port"]
    with _ports_lock:
        ports = dict(profile_ports())
        if profile not in ports or (ports[profile] not in _open_ports and not _free(ports[profile])):
            base = PROFILE_PORT_BASE + 20 * instances.slot()
            free = next((p for p in range(base, base + 20) if p not in ports.values() and _free(p)), 0)
            if not free:
                return STATE["port"]
            ports[profile] = free
            tmp = PORTS_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(ports, f, indent=1)
            os.replace(tmp, PORTS_FILE)
            _ports[0] = ports
        return ports[profile]


def _modes():
    want = set(profile_ports().values()) - {STATE["port"]}
    ok = {p for p in want if p in _open_ports or _free(p)}
    _open_ports.clear()
    _open_ports.update(ok)
    return ["regular@%d" % p for p in [STATE["port"]] + sorted(ok)]


def _profile_of(flow):
    try:
        port = flow.client_conn.sockname[1]
    except (AttributeError, IndexError, TypeError):
        return ""
    return next((k for k, v in profile_ports().items() if v == port), "") if port != STATE["port"] else ""


def _open_port(profile):
    """The port to start this profile's window on, once the proxy really listens there."""
    p = port_for(profile)
    for _ in range(40):
        try:
            socket.create_connection((STATE["host"], p), 0.3).close()
            return p
        except OSError:
            time.sleep(0.2)
    return STATE["port"]


class _Quiet(logging.Filter):
    """Keeps everyday network noise out of proxy.log: dropped connections, and browsers' own refused handshakes
    (told once per host instead of every time)."""
    def __init__(self):
        super().__init__()
        self.seen = set()

    def filter(self, rec):
        exc = rec.exc_info[1] if rec.exc_info and rec.exc_info is not True else None
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return False
        msg = rec.getMessage()
        if "Unhandled error in task" in msg and re.search(r"Connection(Reset|Aborted)Error|WinError (10053|10054|64)|BrokenPipe", msg):
            return False
        m = re.search(r"TLS handshake failed.*?certificate for (\S+)", msg)
        if m:
            if m.group(1) in self.seen:
                return False
            self.seen.add(m.group(1))
        return True


def _browser_major(exe):
    """Chrome and Edge keep a folder named after their full version next to the program file.
    While an update waits for the browser to restart there are TWO such folders and a new_chrome.exe /
    new_msedge.exe next to the program: the running browser is still the OLDER version. Announcing the
    newer one made the User-Agent disagree with the browser's own client hints, and Cloudflare's check
    then looped on every login."""
    majors = []
    try:
        folder = os.path.dirname(exe)
        for name in os.listdir(folder):
            m = re.fullmatch(r"(\d+)\.\d+\.\d+\.\d+", name)
            if m and os.path.isdir(os.path.join(folder, name)):
                majors.append(int(m.group(1)))
        if not majors:
            return 0
        pending = any(os.path.isfile(os.path.join(folder, n)) for n in ("new_chrome.exe", "new_msedge.exe"))
        return min(majors) if pending else max(majors)
    except OSError:
        pass
    return 0


def marked_user_agent(exe):
    """The browser's own User-Agent with the program's marker at the end, so that the header and what
    page scripts read agree. '' when it cannot be built; the proxy then stamps the header as before."""
    marker = (GATE.marker or STATE["marker"]).strip()
    major = _browser_major(exe) if exe and os.name == "nt" else 0
    if not marker or not major or re.search(r'[\x00-\x1f"]', marker) or marker_header(marker):
        return ""                 # a header marker is stamped by the proxy; the browser cannot set it itself
    ua = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/%d.0.0.0 Safari/537.36" % major)
    if os.path.basename(exe).lower() == "msedge.exe":
        ua += " Edg/%d.0.0.0" % major
    return ua + " " + marker


def _passthrough_wanted():
    """The hosts to hand on untouched, and why not if they are refused. A host that skips the proxy only
    carries the marker when the test browser sets it itself, so without that nothing is let past."""
    hosts = GATE.passthrough
    if not hosts:
        return [], ""
    if (GATE.marker or STATE["marker"]).strip():
        cfg = _CFG["cfg"]
        exe = find_browser(cfg) if cfg is not None else None
        if not marked_user_agent(exe):
            return [], ("Hosts past the proxy are turned off: the test browser cannot set the marker itself, "
                        "so the traffic would go without it.")
    return hosts, ""


async def _watch_passthrough(opts, modes):
    applied = None
    while True:
        try:
            now = _modes()
            if now != modes:                   # a new profile: its port opens without a restart
                modes = now
                opts.update(mode=modes)
            hosts, why = _passthrough_wanted()
            if hosts != applied:
                opts.update(ignore_hosts=["^" + re.escape(h) + r":\d+$" for h in hosts])
                applied = list(hosts)
                STATE["passthrough"] = applied
            STATE["pass_note"] = why
        except Exception as e:
            STATE["pass_note"] = "Hosts past the proxy could not be set (%s)." % e
            logging.getLogger("shrike").warning("ignore_hosts not set: %s", e)
        await asyncio.sleep(2)


def start(cfg):
    STATE.update(on=True, started=time.time(), port=instances.port(cfg["proxy"].getint("port")),
                 marker=cfg["proxy"]["user_agent_marker"].strip(), passthrough=[])
    _CFG["cfg"] = cfg
    os.makedirs(CONFDIR, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(LOGFILE, maxBytes=3_000_000, backupCount=2, encoding="utf-8")
    handler.addFilter(_Quiet())
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.setLevel(logging.WARNING)
    logging.getLogger().addHandler(handler)
    threading.Thread(target=_run, daemon=True).start()


def read_uploads_whole():
    """mitmproxy's setting for large bodies also covers requests: an upload over the limit leaves before the request
    hook has run, past scope, pause, pace and marker. This keeps the setting to responses only. Returns False if
    this version of mitmproxy is built differently; large responses are then held in memory instead."""
    try:
        from mitmproxy.proxy.layers.http import HttpStream
        original = HttpStream.check_body_size
    except (ImportError, AttributeError):
        return False
    if getattr(original, "shrike", False):
        return True

    def check_body_size(self, request):
        if request:
            return False
        return (yield from original(self, request))
    check_body_size.shrike = True
    HttpStream.check_body_size = check_body_size
    return True


def _run():
    try:
        from mitmproxy import options
        from mitmproxy.tools.dump import DumpMaster

        from .recorder import Recorder

        async def go():
            first = _modes()
            opts = options.Options(listen_host=STATE["host"], confdir=CONFDIR, mode=first)
            master = DumpMaster(opts, with_termlog=False, with_dumper=False)
            # Bodies over 5 MB are passed straight through instead of being held in memory (and are not stored).
            # The setting belongs to an add-on, so it only exists once the master has loaded its add-ons.
            try:
                if read_uploads_whole():
                    opts.update(stream_large_bodies="5m")
                else:
                    STATE["warning"] = "Large responses are kept in memory: this version of mitmproxy is built in another way."
            except Exception as e:
                STATE["warning"] = "Large responses are not streamed (%s)." % e
                logging.getLogger("shrike").warning("stream_large_bodies not set: %s", e)
            # Some servers send HTTP/2 headers with stray whitespace (e.g. a CSP ending in a space). The strict
            # check would turn those answers into a 502 from the proxy; a browser accepts them, so we do too.
            try:
                opts.update(validate_inbound_headers=False)
            except Exception as e:
                logging.getLogger("shrike").warning("validate_inbound_headers not set: %s", e)
            # HTTP/2 to the upstream server: some hosts end the
            # proxy's HTTP/2 connection at once ("HTTP/2 connection closed: ConnectionTerminated"), so every page
            # load became a 502 while plain HTTP/1.1 worked. HTTP/1.1 on both sides is what browsers fall back to,
            # so it is the default now. Set SHRIKE_HTTP2=1 before starting Shrike to turn HTTP/2 back on.
            # (HTTP/2-specific tests use repeater/h2raw.py, which is not affected by this.)
            try:
                opts.update(http2=(os.environ.get("SHRIKE_HTTP2", "0") == "1"))
            except Exception as e:
                logging.getLogger("shrike").warning("http2 option not set: %s", e)
            WRITER[0] = Writer(HISTORY_DB, program)
            master.addons.add(Recorder(WRITER[0], STATE["marker"], GATE, DOM, INTERCEPT, RULES, profile_of=_profile_of))
            watcher = asyncio.get_running_loop().create_task(_watch_passthrough(opts, first))   # keep a reference
            try:
                await master.run()
            finally:
                watcher.cancel()

        asyncio.run(go())
    except ImportError:
        STATE["error"] = "The proxy engine (mitmproxy) is not installed. Install Shrike again."
    except SystemExit:                  # how mitmproxy says that it could not start listening
        STATE["error"] = "The proxy could not start. Another program probably uses port %d. The reason is in data\\proxy.log." % STATE["port"]
    except Exception as e:
        STATE["error"] = "%s: %s" % (type(e).__name__, e)
        logging.getLogger("shrike").exception("proxy stopped")
    STATE["stopped"] = True


def shutdown(timeout=300):
    """Stops new traffic and writes down what is still waiting. Returns False if something could not be saved."""
    GATE.closing = True
    return WRITER[0].flush(timeout) if WRITER[0] else True


def listening():
    if time.time() - _listen["ts"] > 4:
        try:
            socket.create_connection((STATE["host"], STATE["port"]), 0.4).close()
            _listen["ok"] = True
        except OSError:
            _listen["ok"] = False
        _listen["ts"] = time.time()
    return _listen["ok"]


START_TIME = 120         # seconds: the first start after an update, or on a busy disk, can take a good while


def starting():
    return STATE["on"] and not STATE["stopped"] and not STATE["error"] and time.time() - STATE["started"] < START_TIME and not listening()


def ca_path():
    return os.path.join(CONFDIR, "mitmproxy-ca-cert.pem")


def ca_spki():
    """Fingerprint of the proxy's own certificate key - lets one browser window trust it, nothing else."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    with open(ca_path(), "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    der = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(der).digest()).decode()


def find_browser(cfg):
    custom = cfg["proxy"]["browser"].strip()
    if custom:
        return custom if os.path.isfile(custom) else None
    roots = [os.environ.get(k) for k in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA")]
    for tail in (r"Google\Chrome\Application\chrome.exe", r"Microsoft\Edge\Application\msedge.exe"):
        for root in roots:
            if root and os.path.isfile(os.path.join(root, tail)):
                return os.path.join(root, tail)
    return None


PROFILES = os.path.join(DATA, "browser-profiles")   # one separate profile per test account (A, B, C ...)


def profile_dir(name=""):
    """The default test profile, or a separate one per account, so each keeps its own cookies and logins."""
    name = (name or "").strip()
    if not name:
        return PROFILE
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,20}", name):
        raise RuntimeError("A profile name may only have letters, digits, - and _ (at most 20 characters).")
    return os.path.join(PROFILES, name)


def profiles():
    try:
        return sorted(d for d in os.listdir(PROFILES) if os.path.isdir(os.path.join(PROFILES, d)))
    except OSError:
        return []


def browser_args(exe, spki, url="about:blank", profile="", port=None):
    args = [exe, "--user-data-dir=" + profile_dir(profile), "--proxy-server=http://%s:%d" % (STATE["host"], port or STATE["port"]),
            "--ignore-certificate-errors-spki-list=" + spki, "--no-first-run", "--no-default-browser-check",
            "--disable-background-networking", "--disable-component-update", "--disable-sync",
            "--disable-domain-reliability", "--no-pings", "--disable-default-apps", "--metrics-recording-only",
            "--disable-client-side-phishing-detection",
            # keeps Chrome from fetching its own models and hints through the proxy
            "--disable-features=OptimizationHints,OptimizationHintsFetching,OptimizationGuideModelDownloading,"
            "OptimizationTargetPrediction,MediaRouter,Translate"]
    ua = marked_user_agent(exe)
    if ua:      # header and navigator.userAgent then agree; the proxy sees the marker and adds nothing
        args.append("--user-agent=" + ua)
    args.append("--window-name=Shrike " + (instances.current() + " " if instances.current() else "") + (profile or "test"))
    return args + [url]


APP_PROFILE = os.path.join(DATA, "app-profile")     # Shrike's own window keeps its settings here


def open_app_window(cfg, url):
    """Shows Shrike in a window of its own (no tabs or address bar). False if no Chrome or Edge is found."""
    exe = find_browser(cfg)
    if not exe:
        return False
    os.makedirs(APP_PROFILE, exist_ok=True)
    subprocess.Popen([exe, "--app=" + url, "--user-data-dir=" + APP_PROFILE, "--no-first-run",
                      "--no-default-browser-check", "--window-size=1500,950"], close_fds=True)
    return True


def open_browser(cfg, profile=""):
    if not listening():
        raise RuntimeError("The proxy is not listening, so the browser would not reach anything.")
    if not os.path.isfile(ca_path()):
        raise RuntimeError("The proxy's certificate is not ready yet. Wait a few seconds and try again.")
    exe = find_browser(cfg)
    if not exe:
        raise RuntimeError("Neither Chrome nor Edge was found. Write the path as browser under [proxy] in config.ini.")
    os.makedirs(profile_dir(profile), exist_ok=True)
    subprocess.Popen(browser_args(exe, ca_spki(), "about:blank", profile, _open_port(profile)), close_fds=True)
    return os.path.basename(exe)


def open_url(cfg, url, profile=""):
    """Opens one address in the test browser (a new tab if it is already open)."""
    if not url.startswith(("http://127.0.0.1:", "http://localhost:", "https://", "http://")):
        raise RuntimeError("Only http and https addresses.")
    if not listening():
        raise RuntimeError("The proxy is not listening, so the test browser would not reach the targets.")
    exe = find_browser(cfg)
    if not exe:
        raise RuntimeError("Neither Chrome nor Edge was found. Write the path as browser under [proxy] in config.ini.")
    os.makedirs(profile_dir(profile), exist_ok=True)
    subprocess.Popen(browser_args(exe, ca_spki(), url, profile, _open_port(profile)), close_fds=True)
    return os.path.basename(exe)


def status(cfg):
    h = History(HISTORY_DB)
    try:
        n, hosts, senders = h.count(), h.hosts(), h.senders()
    finally:
        h.close()
    up = STATE["on"] and not STATE["stopped"] and listening()
    err = STATE["error"]
    if STATE["on"] and not up and not err and (STATE["stopped"] or not starting()):
        err = "The proxy did not start on port %d. The reason is in data\\proxy.log." % STATE["port"]
    return {"on": STATE["on"], "listening": up, "host": STATE["host"], "port": STATE["port"], "count": n,
            "hosts": hosts, "error": err, "marker": GATE.marker or STATE["marker"], "browser": bool(find_browser(cfg)),
            "scope": (GATE.d["active"] or {}).get("name", "") if GATE.defined() else "", "scoped": GATE.defined(),
            "paused": GATE.paused, "senders": senders, "program": program(), "warning": STATE.get("warning", "") or STATE.get("pass_note", ""),
            "profiles": profiles(), "passthrough": STATE.get("passthrough", []),
            "browser_ua": marked_user_agent(find_browser(cfg))}
