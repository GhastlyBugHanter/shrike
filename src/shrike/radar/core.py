"""One radar cycle: fetch a platform's programs, compare with memory, return what is new."""
import json
import os
import re
import time
from dataclasses import dataclass

NEW, REOPENED, SCOPE, BOUNTY = "NEW PROGRAM", "REOPENED", "NEW SCOPE", "NOW PAYS"


@dataclass
class Event:
    kind: str
    platform: str
    pid: str
    name: str
    url: str
    bounty: bool
    detail: str = ""

    def line(self):
        money = "bounty" if self.bounty else "no bounty"
        s = "%s [%s] %s (%s)" % (self.kind, self.platform, self.name or self.pid, money)
        return s + (" - " + self.detail if self.detail else "")


JUST_FOUND = 3 * 3600  # a program read straight from the platform may be missing from the slower public list for a while


def _shown(fresh):
    return ", ".join(i for i, _ in fresh[:3]) + (" (+%d more)" % (len(fresh) - 3) if len(fresh) > 3 else "")


def run_scopes(store, source, log=print):
    """New scope rows only, from a second list beside a platform's own API. Opens, closes and adds no program."""
    plat, events = source.platform, []
    listed = source.list()
    if listed is None:
        return []
    known = store.programs(plat)
    for p in listed:
        r = known.get(p.pid)
        if r is None or not r["open"] or p.scopes is None:
            continue
        have = store.scope_idents(plat, p.pid)
        fresh = list(dict((i, t) for i, t in p.scopes if i not in have).items())
        store.add_scopes(plat, p.pid, fresh)
        if r["scopes_checked"] is None:
            store.scopes_done(plat, p.pid, r["fingerprint"])
        elif fresh:
            events.append(Event(SCOPE, plat, p.pid, p.name, p.url, bool(r["bounty"]), _shown(fresh)))
    for e in events:
        store.add_event(e.kind, e.platform, e.pid, e.line(), e.detail)
    source.done()
    store.commit()
    return events


def run_cycle(store, source, refresh=15, max_event_details=30, log=print, reopen_days=0):
    """Returns events for one platform. First run with a source only records a baseline.
    A program that was gone for less than reopen_days comes back without an event: the public lists drop
    programs for a few hours at a time, and platforms pause and resume them."""
    plat = source.platform
    listed = source.list()
    if listed is None:
        return []  # list unchanged since last time
    base_key = "baseline:%s:%s" % (plat, source.kind)
    baseline = store.meta(base_key) is None
    known = store.programs(plat)
    had_any = bool(known)
    events, by_pid, want_now, unseen = [], {}, [], []
    partial = getattr(source, "partial", False)      # only the newest programs, not the whole list

    for p in listed:
        by_pid[p.pid] = p
        old = known.get(p.pid)
        ev = None
        if p.open and old is None:
            ev = Event(NEW, plat, p.pid, p.name, p.url, p.bounty)
            unseen.append(p.name or p.pid)
        elif p.open and not old["open"]:
            away = time.time() - (old["closed_at"] or old["last_seen"] or 0)
            if away >= reopen_days * 86400:
                ev = Event(REOPENED, plat, p.pid, p.name, p.url, p.bounty, "existed before, so no head start")
        elif p.open and p.bounty and not old["bounty"]:
            ev = Event(BOUNTY, plat, p.pid, p.name, p.url, p.bounty)
        store.upsert_program(plat, p)
        if ev and not baseline:
            events.append(ev)
            want_now.append(p.pid)

    # Programs gone from the list count as closed - unless the list looks cut off.
    open_known = [pid for pid, r in known.items() if r["open"]]
    now = time.time()
    gone = [] if partial else [pid for pid in open_known
                               if pid not in by_pid and (not reopen_days or now - known[pid]["first_seen"] > JUST_FOUND)]
    if len(open_known) > 10 and len(gone) > len(open_known) / 2:
        log("  warning [%s]: the list looks cut off (%d of %d missing), closing nothing" %
            (plat, len(gone), len(open_known)))
    else:
        for pid in gone:
            store.mark_closed(plat, pid)

    # Scope rows.
    known = store.programs(plat)
    if partial:
        todo = want_now[:max_event_details]
    elif all(p.scopes is not None for p in listed):
        todo = [p.pid for p in listed]
    else:
        changed, never, oldest = [], [], []
        for p in listed:
            r = known[p.pid]
            if not p.open or p.pid in want_now:
                continue
            if r["scopes_checked"] is None:
                never.append(p.pid)
            elif p.fingerprint is not None:
                if p.fingerprint != r["fingerprint"]:
                    changed.append(p.pid)
            else:
                oldest.append((r["scopes_checked"], p.pid))
        rest = changed + never + [pid for _, pid in sorted(oldest)]
        todo = want_now[:max_event_details] + rest[:refresh]

    for pid in todo:
        p, r = by_pid[pid], known[pid]
        if p.scopes is None:
            try:
                rows = source.detail(p)
            except Exception as e:  # one bad program must not stop the cycle
                log("  error [%s] %s: %s" % (plat, pid, e))
                continue
        else:
            rows = p.scopes
        had_check = r["scopes_checked"] is not None
        # The first time an API is read for a program known from the public list, its spelling of a host may differ.
        api = source.kind == "api"
        first_api = api and had_check and r["api_checked"] is None
        have = store.scope_idents(plat, pid)
        fresh = [(i, t) for i, t in rows if i not in have]
        fresh = list(dict(fresh).items())
        store.add_scopes(plat, pid, fresh)
        if not partial:         # else the full list does the first check, silently
            store.scopes_done(plat, pid, p.fingerprint)
        if api:
            store.api_done(plat, pid)
        if fresh and first_api and not baseline and pid not in want_now:
            log("  [%s] %s: %d entries only the API had, saved without a notice" % (plat, p.name or pid, len(fresh)))
        elif fresh and had_check and not baseline and p.open and pid not in want_now:
            events.append(Event(SCOPE, plat, pid, p.name, p.url, p.bounty, _shown(fresh)))

    for e in events:
        store.add_event(e.kind, e.platform, e.pid, e.line(), e.detail)
    store.set_meta(base_key, str(time.time()))
    source.done()
    store.commit()
    if baseline:
        log("  [%s] baseline saved via %s: %d programs" % (plat, source.kind, len(listed)))
        if had_any and unseen and len(unseen) < len(listed):
            log("  [%s] were not in the old list: %s%s" % (plat, ", ".join(unseen[:20]), " ..." if len(unseen) > 20 else ""))
    return events


def export_scope(store, platform, pid, folder):
    """Write a program's in-scope rows as a scope file for the toolkit's step 2 (scope & safety)."""
    r = store.programs(platform).get(pid)
    if not r:
        return None
    os.makedirs(os.path.join(folder, platform), exist_ok=True)
    path = os.path.join(folder, platform, re.sub(r"[^A-Za-z0-9._-]+", "_", pid)[-80:] + ".json")
    doc = {"platform": platform, "program": pid, "name": r["name"], "url": r["url"],
           "bounty": bool(r["bounty"]), "exported": time.strftime("%Y-%m-%d %H:%M:%S"),
           "rules_read": False,  # set to true yourself after reading the program's rules
           "in_scope": [{"target": i, "type": t} for i, t in store.scope_rows(platform, pid)]}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
    return path
