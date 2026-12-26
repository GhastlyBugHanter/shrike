"""A yes from the user before a call: every send from an agent that the user wants to be asked about, and in YOLO mode
what deletes or loosens the limits. Shrike's own chat asks in the chat itself.

One yes covers one call, for the program it was asked about, and is used within ten minutes."""
import hashlib
import json
import time

SENDS = {"repeater_send", "send_as", "ab_test", "parallel_send", "session_check"}
WAIT, KEEP = 40, 600


def check(gate, name, args, wait=None, who="An agent", what="", kind="send"):
    """Returns when the call may go on. Raises ValueError for the assistant to read."""
    if name not in SENDS and not what:
        return
    active = gate.d.get("active") or {}
    shown = json.dumps(args or {}, ensure_ascii=False, sort_keys=True)
    mark = hashlib.sha256(json.dumps([name, shown, active.get("platform"), active.get("pid")]).encode("utf-8")).hexdigest()
    if gate.take_yes(mark, KEEP):
        return
    lines = "\n".join("%s: %s" % (k, v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)) for k, v in sorted((args or {}).items()))
    if len(lines) > 1500:
        raise ValueError("The call is too long for the user to read (%d characters, at most 1500), so nothing was done. Make it shorter." % len(lines))
    text = ("%s wants to do this: %s.\n%s" % (who, what, lines)) if what else "%s wants to send with %s, to %s.\n%s" % (who, name, active.get("name") or "no chosen program", lines)
    if len(text) > gate.QUESTION:
        raise ValueError("The question is too long for the user to read, so nothing was done. Change fewer things at a time.")
    ask_id = gate.ask_send(text, mark, kind)
    end = time.time() + (WAIT if wait is None else wait)
    while time.time() < end:
        if gate.take_yes(mark, KEEP):
            return
        if not gate.waiting(ask_id):
            if gate.take_yes(mark, KEEP):            # answered between the two looks
                return
            raise ValueError("The user said no, so nothing was done. Do not ask again for the same thing.")
        time.sleep(0.25)
    raise ValueError("Nothing was done yet. The user has to say yes in Shrike, under Scope and rules. Tell them, and make the same call again after that.")
