"""Two guards for everything Shrike sends and receives. The other side may be hostile.

check: a target's name can point back at this computer or the home network. Without this an assistant, or a request you
send without looking, could reach Shrike's own buttons, a router or another local service through a host in scope.
unpack: a small packed answer can swell to gigabytes. Unpacking stops at a fixed size."""
import ipaddress
import zlib

ALLOW_LOCAL = [False]                      # local_targets under [proxy] in config.ini
OWN = set()                                # ports Shrike itself listens on, whatever they are set to
MAX_UNPACKED = 50 * 1024 * 1024


def _own(port):
    return port in OWN or 9777 <= port <= 9999 and port % 10 in (7, 8, 9) or 19800 <= port < 20000


def check(sock):
    """Looks at the address the socket really reached, so a name that changes its answer cannot slip past."""
    try:
        peer = sock.getpeername()
        ip = ipaddress.ip_address(peer[0].split("%")[0])
    except (OSError, ValueError, IndexError, AttributeError):
        sock.close()
        raise PermissionError("The address of the other side could not be read, so nothing was sent.")
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_loopback and _own(peer[1]):
        sock.close()
        raise PermissionError("The host points to Shrike itself, so nothing was sent.")
    if not ip.is_global and not ALLOW_LOCAL[0]:
        sock.close()
        raise PermissionError("The host points to %s, which is on this computer or a private network, so nothing was sent. "
                              "If you test your own lab, write local_targets = yes under [proxy] in config.ini and restart." % ip)
    return sock


def _zlib(data, wbits, limit):
    out, size = [], 0
    while data and size < limit:
        d = zlib.decompressobj(wbits)
        part = d.decompress(data, limit - size)
        out.append(part)
        size += len(part)
        if not d.eof or wbits != 31:
            break
        data = d.unused_data                # a gzip file may hold several parts
    return b"".join(out)


def _brotli(data, limit):
    import brotli
    d, out, size = brotli.Decompressor(), [], 0
    for i in range(0, len(data), 64):       # small bites: even one bite can swell a lot
        part = d.process(data[i:i + 64])
        out.append(part)
        size += len(part)
        if size >= limit:
            break
    return b"".join(out)[:limit]


def _zstd(data, limit):
    try:
        from compression.zstd import ZstdDecompressor
        return ZstdDecompressor().decompress(data, limit)
    except ImportError:
        import io

        import zstandard
        with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data), read_across_frames=True) as r:
            return r.read(limit)


def unpack(data, encoding, limit=MAX_UNPACKED):
    """The body in clear, at most limit bytes. What cannot be unpacked comes back as it was."""
    enc = (encoding or "").strip().lower()
    try:
        if enc in ("gzip", "x-gzip"):
            return _zlib(data, 31, limit)
        if enc == "deflate":
            try:
                return _zlib(data, 15, limit)
            except zlib.error:
                return _zlib(data, -15, limit)
        if enc == "br":
            return _brotli(data, limit)
        if enc == "zstd":
            return _zstd(data, limit)
    except Exception:
        pass
    return data


def content(msg):
    """The unpacked body of a message in the proxy."""
    if not hasattr(msg, "raw_content"):
        return msg.get_content(strict=False) or b""
    raw = msg.raw_content or b""
    return unpack(raw, msg.headers.get("content-encoding", "")) if raw else b""
