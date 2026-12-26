"""Cleaning secrets out of the history: mask or delete, then compact the database so old values leave the disk.

Masking replaces values, never names: a Cookie header stays, its value becomes [masked]. In bodies only
JSON and form fields with secret-sounding names are touched (password, token, card number, cvc ...).
Saved A/B accounts are kept on purpose: they are the sessions you chose to keep."""
import json
import os
import re
import sqlite3
import time
import urllib.parse

from . import locks

MASK = "[masked]"
MASKS = (MASK, "[maskerat]")          # the second is in older histories
SECRET_HEADER = re.compile(r"cookie|authori[sz]ation|token|secret|session|api[-_]?key|password|csrf|xsrf|signature|credential", re.I)
SECRET_FIELD = re.compile(r"pass(word|wd|phrase)|^pass$|^pass[-_.]|[-_.\[]pass([-_.\]]|$)|(^|[-_.\[])pwd([-_.\]]|$)|mot[-_]?de[-_]?passe|passwort|contrase|secret|token|api[-_]?key|card[-_]?(number|num|no)?$|^pan$|cc[-_]?(number|num)|"
                          r"cvc|cvv|cvn|security[-_]?code|^otp$|one[-_]?time|^pin$|private[-_]?key|refresh|session|^code$", re.I)
LOGIN_FIELD = re.compile(r"pass(word|wd|phrase)|^pass$|^pass[-_.]|[-_.\[]pass([-_.\]]|$)|(^|[-_.\[])pwd([-_.\]]|$)|mot[-_]?de[-_]?passe|passwort|contrase", re.I)
# Masked the moment a request is saved: what you type by hand and never need back from the history.
# Cookies and tokens are left alone at save time, because Repeater, A/B and the fuzzer replay stored requests with them.
SAVE_FIELD = re.compile(r"pass(word|wd|phrase)|^pass$|^pass[-_.]|[-_.\[]pass([-_.\]]|$)|(^|[-_.\[])pwd([-_.\]]|$)|mot[-_]?de[-_]?passe|passwort|contrase|card[-_]?(number|num|no)$|^pan$|cc[-_]?(number|num)|cvc|cvv|cvn|security[-_]?code", re.I)


def _mask_headers(raw_json):
    try:
        hs = json.loads(raw_json or "[]")
    except ValueError:
        return raw_json, False
    out, changed = [], False
    for k, v in hs:
        if SECRET_HEADER.search(k) and v not in MASKS:
            v, changed = MASK, True
        out.append([k, v])
    return json.dumps(out), changed


_STRING = r'"[^"\\]*(?:\\.[^"\\]*)*"'
_JSON = re.compile(r'(%s)(\s*:\s*)?(?:(?<=[:\s])(%s|-?\d[\d.eE+-]*))?' % (_STRING, _STRING), re.S)
_PART = re.compile(r'(form-data;[^\S\r\n]*name="([^"\r\n]{1,200})"[^\S\r\n]*\r?\n(?:[^\r\n]{1,500}\r?\n){0,8}\r?\n)(.*?)(?=\r?\n--)', re.S)


def _key(literal):
    try:
        return json.loads(literal) if "\\" in literal else literal[1:-1]
    except ValueError:
        return literal[1:-1]


def mask_body(body, pattern=SECRET_FIELD):
    """Returns (new bytes, changed). Only the secret values themselves are replaced: order, spacing, repeated
    names and everything else stay exactly as they were sent."""
    if not body:
        return body, False
    raw = bytes(body)
    changed = [False]
    if raw[:2] == b"--" and b"form-data" in raw[:2000] and b"\n--" in raw:

        def part(m):
            if pattern.search(m.group(2)) and m.group(3) and m.group(3) not in MASKS:
                changed[0] = True
                return m.group(1) + MASK
            return m.group(0)
        text = raw.decode("latin-1")
        end = text.rfind("\n--") + 3              # every part ends before this, so no search runs on to the end in vain
        new = _PART.sub(part, text[:end]) + text[end:]
        return (new.encode("latin-1"), True) if changed[0] else (body, False)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return body, False
    s = text.strip()
    if s[:1] in ("{", "["):

        def pair(m):
            v = m.group(3)
            if m.group(2) and v and pattern.search(_key(m.group(1))) and v not in ('""',) + tuple('"%s"' % x for x in MASKS):
                changed[0] = True
                return m.group(1) + m.group(2) + '"%s"' % MASK
            return m.group(0)
        new = _JSON.sub(pair, text)
        return (new.encode("utf-8"), True) if changed[0] else (body, False)
    if "=" in s and "\n" not in s and " " not in s[:200]:
        out = []
        for item in text.split("&"):
            k, eq, v = item.partition("=")
            if eq and v.strip() and pattern.search(urllib.parse.unquote_plus(k.strip())) and urllib.parse.unquote_plus(v.strip()) not in MASKS:
                item, changed[0] = k + "=" + urllib.parse.quote_plus(MASK), True
            out.append(item)
        if changed[0]:
            return "&".join(out).encode("utf-8"), True
    return body, False


def has_login(body):
    return mask_body(body, LOGIN_FIELD)[1]


def _where(host, older_hours, program="", hosts=None):
    """host: one host. hosts: a list (the chosen program's). program: the label on newer rows."""
    sql, args = " WHERE 1=1", []
    if host:
        sql += " AND host=?"
        args.append(host)
    if hosts is not None:
        sql += " AND host IN (SELECT value FROM json_each(?))"
        args.append(json.dumps(list(hosts)))
    if program:
        sql += " AND program=?"
        args.append(program)
    if older_hours:
        sql += " AND ts<?"
        args.append(time.time() - float(older_hours) * 3600)
    return sql, args


def _has(db, table):
    return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone())


def _begin(db):
    """Takes the write lock now, so what is read before a write cannot be changed by another connection meanwhile."""
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")


def _tell(progress, **kw):
    if progress:
        progress(**kw)


def _batches(db, where, args, size=200):
    """Row ids in steps, so nothing big is ever held in memory and other tools get to write in between."""
    last = 0
    while True:
        ids = [r[0] for r in db.execute("SELECT id FROM flows" + where + " AND id>? ORDER BY id LIMIT ?", args + [last, size])]
        if not ids:
            return
        last = ids[-1]
        yield ids


def _resp(db, r):
    from .history import unpack
    if r["resp_hash"]:
        b = db.execute("SELECT zip, data FROM blobs WHERE hash=?", (r["resp_hash"],)).fetchone()
        return unpack(b["zip"], b["data"]) if b else b""
    return bytes(r["resp_body"] or b"")


def _put_resp(db, flow_id, raw):
    from .history import BLOB_MIN, pack
    if len(raw) >= BLOB_MIN:
        row = pack(bytes(raw))
        _begin(db)
        db.execute("INSERT OR IGNORE INTO blobs(hash,zip,size,data) VALUES(?,?,?,?)", row)
        db.execute("UPDATE flows SET resp_body=NULL, resp_hash=? WHERE id=?", (row[0], flow_id))
        return row[0]
    db.execute("UPDATE flows SET resp_body=?, resp_hash=NULL WHERE id=?", (raw, flow_id))
    return None


def preview(db, host="", older_hours=0, program="", hosts=None):
    w, a = _where(host, older_hours, program, hosts)
    total = db.execute("SELECT COUNT(*) FROM flows" + w, a).fetchone()[0]
    logins = secrets = 0
    for r in db.execute("SELECT req_headers, resp_headers, req_body FROM flows" + w, a):
        if has_login(r["req_body"]):
            logins += 1
        if _mask_headers(r["req_headers"])[1] or _mask_headers(r["resp_headers"])[1] or mask_body(r["req_body"])[1]:
            secrets += 1
    rep_secret = 0
    if _has(db, "repeater"):
        rep_secret = sum(1 for r in db.execute("SELECT raw FROM repeater") if _mask_raw(r["raw"] or "")[1])
    return {"locked": total - _count(db, w + _open(db), a), "saved": _count(db, w + _open(db), a) - _count(db, w + _kept(db), a),
            "flows": total, "logins": logins, "with_secrets": secrets, "repeater_with_secrets": rep_secret}


def _host(target):
    return urllib.parse.urlsplit(target if "://" in (target or "") else "https://" + (target or "")).hostname or ""


def _mask_raw(raw):
    head, sep, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines, changed = [], False
    for i, ln in enumerate(head.split("\n")):
        if i and ":" in ln:
            k, v = ln.split(":", 1)
            if SECRET_HEADER.search(k) and v.strip() not in MASKS:
                ln, changed = "%s: %s" % (k, MASK), True
        lines.append(ln)
    nb, bchanged = mask_body(body.encode("utf-8"))
    return "\n".join(lines) + sep + (nb.decode("utf-8") if bchanged else body), changed or bchanged


def mask(db, mode, host="", older_hours=0, program="", hosts=None, progress=None):
    """mode 'logins' (only requests with password fields) or 'secrets' (every secret header and field)."""
    w, a = _where(host, older_hours, program, hosts)
    chosen, w = _count(db, w, a), w + _open(db)
    n = done = 0
    total = db.execute("SELECT COUNT(*) FROM flows" + w, a).fetchone()[0]
    known = {}                                     # one stored body is masked once: old hash -> new hash, or None = clean
    for ids in _batches(db, w, a):
        _begin(db)
        for fid in ids:
            r = db.execute("SELECT id, req_headers, resp_headers, req_body, resp_body, resp_hash FROM flows WHERE id=?", (fid,)).fetchone()
            if not r or (mode == "logins" and not has_login(r["req_body"])):
                continue
            rh, c1 = _mask_headers(r["req_headers"])
            sh, c2 = _mask_headers(r["resp_headers"])
            body, c3 = mask_body(r["req_body"])
            h, c4 = r["resp_hash"], False
            if h and h in known:
                if known[h]:
                    db.execute("UPDATE flows SET resp_hash=? WHERE id=?", (known[h], fid))
                    c4 = True
            else:
                resp, c4 = mask_body(_resp(db, r))
                if c4:
                    new = _put_resp(db, fid, resp)
                if h and (not c4 or new):
                    known[h] = new if c4 else None
            if c1 or c2 or c3 or c4:
                db.execute("UPDATE flows SET req_headers=?, resp_headers=?, req_body=?, masked=1 WHERE id=?", (rh, sh, body, fid))
                n += 1
        db.commit()
        done += len(ids)
        _tell(progress, step="Masking", done=done, total=total)
    reps = 0
    if mode == "secrets" and not host and hosts is None and not program and _has(db, "repeater"):
        for r in db.execute("SELECT id, raw, target FROM repeater").fetchall():
            if _has(db, "locks") and locks.covers(db, _host(r["target"])):
                continue
            new, c = _mask_raw(r["raw"] or "")
            if c:
                db.execute("UPDATE repeater SET raw=? WHERE id=?", (new, r["id"]))
                reps += 1
        db.commit()
    return {"masked": n, "locked": chosen - total, "repeater": reps, "packed": finish(db, progress)}


def _drop(db, ids):
    marks = ",".join("?" * len(ids))
    db.execute("DELETE FROM ws WHERE flow_id IN (%s)" % marks, ids)
    db.execute("DELETE FROM flows WHERE id IN (%s)" % marks, ids)
    if _has(db, "repeater_sends"):
        db.execute("DELETE FROM repeater_sends WHERE flow_id IN (%s)" % marks, ids)


def _kept(db):
    """Requests you saved in a workspace, wrote a note on or locked are never cleaned away."""
    sql = " AND COALESCE(note,'')=''"
    if _has(db, "ws_items"):
        sql += " AND id NOT IN (SELECT flow_id FROM ws_items WHERE flow_id IS NOT NULL)"
    return sql + _open(db)


def _open(db):
    """Requests behind a locked report are left exactly as they are."""
    return " AND NOT " + locks.LOCKED if _has(db, "locks") else ""


def _count(db, where, args):
    return db.execute("SELECT COUNT(*) FROM flows" + where, args).fetchone()[0]


def delete(db, host="", older_hours=0, program="", hosts=None, progress=None):
    w, a = _where(host, older_hours, program, hosts)
    chosen, left, w = _count(db, w, a), _count(db, w + _open(db), a), w + _kept(db)
    total, n = _count(db, w, a), 0
    for ids in _batches(db, w, a, 500):
        _drop(db, ids)
        db.commit()
        n += len(ids)
        _tell(progress, step="Deleting", done=n, total=total)
    return {"deleted": n, "locked": chosen - left, "saved": left - total, "packed": finish(db, progress)}


def prune(db, keep_days, progress=None):
    """Deletes exchanges older than keep_days, except those saved in a workspace. Returns how many went."""
    if not keep_days or keep_days <= 0:
        return 0
    before, n = time.time() - float(keep_days) * 86400, 0
    for ids in _batches(db, " WHERE ts<?" + _kept(db), [before], 500):
        _drop(db, ids)
        db.commit()
        n += len(ids)
    db.execute("DELETE FROM outside WHERE ts<?", (before,))
    db.commit()
    if n:
        finish(db, progress)
    return n


def unshared(db):
    """Is any response still stored inside its row?"""
    from .history import BLOB_MIN
    return bool(db.execute("SELECT 1 FROM flows WHERE resp_hash IS NULL AND length(resp_body)>=? LIMIT 1", (BLOB_MIN,)).fetchone())


def share_bodies(db, progress=None):
    """Moves response bodies still stored inside their row into the shared, compressed store. Every body is
    unpacked and compared before the old copy goes. Safe to stop: each step is complete in itself."""
    from .history import BLOB_MIN, pack, unpack
    total = db.execute("SELECT COALESCE(MAX(id),0) FROM flows").fetchone()[0]
    moved = saved = last = 0
    while True:
        _begin(db)
        rows = db.execute("SELECT id FROM flows WHERE id>? AND resp_hash IS NULL AND length(resp_body)>=? ORDER BY id LIMIT 50", (last, BLOB_MIN)).fetchall()
        if not rows:
            db.rollback()
            break
        for (fid,) in rows:
            raw = bytes(db.execute("SELECT resp_body FROM flows WHERE id=?", (fid,)).fetchone()[0])
            row = pack(raw)
            have = db.execute("SELECT zip, data FROM blobs WHERE hash=?", (row[0],)).fetchone()
            if not have:
                db.execute("INSERT INTO blobs(hash,zip,size,data) VALUES(?,?,?,?)", row)
                have = (row[1], row[3])
            if unpack(have[0], have[1]) != raw:
                raise RuntimeError("The check of request %d did not match, so nothing more was moved." % fid)
            db.execute("UPDATE flows SET resp_hash=?, resp_body=NULL WHERE id=?", (row[0], fid))
            moved, saved, last = moved + 1, saved + len(raw), fid
        db.commit()
        _tell(progress, step="Merging duplicates", done=last, total=total)
    return {"moved": moved, "bytes": saved, "packed": finish(db, progress)}


OPEN_WS = 6 * 3600       # a WebSocket quiet for this long is taken as closed


def move_to(db, dest_path, host="", older_hours=0, program="", hosts=None, progress=None):
    """Archive: copies the chosen exchanges to another session's history, checks the copy, then removes them here.
    Requests saved in a workspace or with a note are copied but also stay. WebSockets that may still be open are left.
    Each step holds the write lock from reading to deleting, so nothing that arrives meanwhile is missed."""
    from .history import History
    w, a = _where(host, older_hours, program, hosts)
    recent = time.time() - OPEN_WS
    w += (" AND NOT ((COALESCE(status,0)=101 OR ws_count>0) AND (ts>? OR id IN (SELECT flow_id FROM ws WHERE ts>?)))")
    a = a + [recent, recent]
    total = db.execute("SELECT COUNT(*) FROM flows" + w, a).fetchone()[0]
    if not total:
        return {"moved": 0, "kept": 0, "packed": True}
    out, done, gone = History(dest_path), 0, 0
    cols = [r[1] for r in db.execute("PRAGMA table_info(flows)")]
    sql = "INSERT INTO flows(%s) VALUES(%s)" % (",".join(cols), ",".join("?" * len(cols)))
    try:
        if out.count():
            raise ValueError("That session already has a history. Choose a new name.")
        for ids in _batches(db, w, a, 100):
            marks = ",".join("?" * len(ids))
            _begin(db)
            rows = db.execute("SELECT %s FROM flows WHERE id IN (%s)" % (",".join(cols), marks), ids).fetchall()
            msgs = db.execute("SELECT flow_id,ts,from_client,is_text,content,len FROM ws WHERE flow_id IN (%s) ORDER BY id" % marks, ids).fetchall()
            _begin(out.db)
            for h in {r["resp_hash"] for r in rows if r["resp_hash"]}:
                b = db.execute("SELECT hash,zip,size,data FROM blobs WHERE hash=?", (h,)).fetchone()
                if b:
                    out.db.execute("INSERT OR IGNORE INTO blobs(hash,zip,size,data) VALUES(?,?,?,?)", tuple(b))
            try:
                out.db.executemany(sql, [tuple(r) for r in rows])
            except sqlite3.IntegrityError:
                raise RuntimeError("The other session is saving traffic of its own, so the move was stopped. What was not moved is still here.")
            out.db.executemany("INSERT INTO ws(flow_id,ts,from_client,is_text,content,len) VALUES(?,?,?,?,?,?)", [tuple(r) for r in msgs])
            out.db.commit()
            look = "SELECT f.id, f.uid, f.resp_hash, length(f.resp_body), length(f.req_body), (SELECT size FROM blobs b WHERE b.hash=f.resp_hash), " \
                   "(SELECT COUNT(*) FROM ws WHERE flow_id=f.id) FROM flows f WHERE f.id IN (%s) ORDER BY f.id" % marks
            if [tuple(r) for r in db.execute(look, ids)] != [tuple(r) for r in out.db.execute(look, ids)]:
                raise RuntimeError("The copy did not match, so nothing more was moved.")
            free = [r[0] for r in db.execute("SELECT id FROM flows WHERE id IN (%s)" % marks + _kept(db), ids)]
            if free:
                _drop(db, free)
            db.commit()
            done, gone = done + len(rows), gone + len(free)
            _tell(progress, step="Moving to the archive", done=done, total=total)
    except BaseException:
        db.rollback()
        raise
    finally:
        out.close()
    return {"moved": done, "kept": done - gone, "packed": finish(db, progress)}


BUSY = [None]        # the app's "no tool may send now" switch, told while the file is rewritten


def finish(db, progress=None):
    """Drops bodies nothing points at any more, then rewrites the file so old values leave the disk."""
    _tell(progress, step="Compacting the database", done=0, total=0)
    if _has(db, "blobs"):
        _begin(db)
        db.execute("DELETE FROM blobs WHERE hash NOT IN (SELECT resp_hash FROM flows WHERE resp_hash IS NOT NULL)")
        db.commit()
    if BUSY[0]:
        BUSY[0](True)
    try:
        return compact(db)
    finally:
        if BUSY[0]:
            BUSY[0](False)


def room(db):
    """(bytes needed, bytes free) for rewriting the file: a copy in the temp folder and one in the log."""
    import shutil
    path = next((r[2] for r in db.execute("PRAGMA database_list") if r[1] == "main"), "")
    if not path:
        return 0, 1
    page, count, free = (db.execute("PRAGMA " + k).fetchone()[0] for k in ("page_size", "page_count", "freelist_count"))
    return int(page * (count - free) * 2.2) + 50_000_000, shutil.disk_usage(os.path.dirname(path)).free


PACK_WAIT = 60       # seconds to wait for a search or another program to let go of the file
WHY = [""]           # why the last packing did not finish


def compact(db):
    """Rewrites the file so masked and deleted values are not left in free pages or the write-ahead log. True only when
    the file on disk really is the new, smaller one: in WAL mode a single reader is enough to leave the old one there."""
    WHY[0] = ""
    need, have = room(db)
    if have < need:
        WHY[0] = "%.1f GB of free disk space is needed, and there is %.1f." % (need / 1024 ** 3, have / 1024 ** 3)
        return False
    path = next((r[2] for r in db.execute("PRAGMA database_list") if r[1] == "main"), "")
    end, packed = time.time() + PACK_WAIT, False

    def settle():
        """Moves the log into the file. False while somebody still reads the old pages."""
        return db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0
    while True:
        try:
            if not packed:
                settle()
                db.execute("VACUUM")
                packed = True
            if settle():
                size, count = (db.execute("PRAGMA " + k).fetchone()[0] for k in ("page_size", "page_count"))
                if not path or os.path.getsize(path) <= size * count:
                    return True
        except sqlite3.OperationalError as e:
            if "locked" not in str(e) and "busy" not in str(e):
                raise
        if time.time() >= end:
            WHY[0] = "Another program or a search kept reading the database. Close it and click the button again."
            return False
        time.sleep(0.4)
