"""The assistant's tools by name. A plain list with no other imports: the MCP server reads it even when Shrike is off."""

TOOLS = [
    {"name": "status", "description": "Active program, scope rules, User-Agent marker, pace and whether traffic is paused. Call this first.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "history_search", "description": "Search the proxy history (newest first). Returns id, method, host, path, status, size.",
     "inputSchema": {"type": "object", "properties": {
         "q": {"type": "string", "description": "Text to find in host or path (or headers/bodies with deep=true)"},
         "host": {"type": "string"}, "method": {"type": "string"}, "status": {"type": "string", "description": "2, 3, 4 or 5"},
         "deep": {"type": "boolean"}, "limit": {"type": "integer", "description": "max 100"},
         "before": {"type": "integer", "description": "only ids below this; a deep search that ran out of time says which"}}}},
    {"name": "history_get", "description": "One stored request and its response by history id. Secret header values are shown as [hidden].",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}, "body_limit": {"type": "integer"}}, "required": ["id"]}},
    {"name": "repeater_send", "description": "Send one HTTP request through Shrike (scope, pace and User-Agent marker are enforced). "
     "raw = request text 'METHOD /path HTTP/1.1\\nHeader: value\\n\\nbody'. target = 'https://host[:port]'. "
     "base_flow = history id whose real values replace headers given as [hidden]. Returns the stored response. "
     "A Host header that differs from the target needs foreign_host=true. It does not ask for changing=true, so be careful with writes.",
     "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}, "raw": {"type": "string"},
                                                       "base_flow": {"type": "integer"}, "body_limit": {"type": "integer"},
                                                       "foreign_host": {"type": "boolean", "description": "the Host header is meant to differ from the target"}},
                     "required": ["target", "raw"]}},
    {"name": "dom_log", "description": "What the DOM monitor has seen: postMessage listeners (and whether they check the sender), messages and canary sinks.",
     "inputSchema": {"type": "object", "properties": {"origin": {"type": "string"}}}},
    {"name": "workspace_read", "description": "The active program's workspace: rules text, leads, do-not-repeat list, cleanup list, saved requests.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "workspace_add", "description": "Add a note to the active program's workspace. kind: lead, avoid (do not repeat), cleanup, saved.",
     "inputSchema": {"type": "object", "properties": {"kind": {"type": "string", "enum": ["lead", "avoid", "cleanup", "saved"]},
                                                       "text": {"type": "string"}, "flow_id": {"type": "integer"}},
                     "required": ["kind", "text"]}},
]

_FLOW = {"type": "integer", "description": "history id"}
_JOB = "Returns a job_id at once; follow it with job_status."
_CHANGING = {"type": "boolean", "description": "must be true for POST, PUT, PATCH and DELETE, and for a GET whose address says it does something (delete, cancel, logout ...)"}
TOOLS += [
    {"name": "control_list", "description": "Every function of Shrike, for the tool control: settings, scope, rules, Intercept, Fuzzer, accounts and the rest. Works without YOLO mode.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "control", "description": "Use any function of Shrike as the user's own window does. Only works while the user has turned on YOLO mode. Nothing is hidden in the answers: do not repeat passwords, cookies or tokens. "
     "Deleting, and anything that widens scope or limits or resumes traffic, waits for the user's click. See control_list for names and fields.",
     "inputSchema": {"type": "object", "properties": {"function": {"type": "string", "description": "e.g. proxy/flow"}, "fields": {"type": "object"},
                                                       "change": {"type": "boolean", "description": "true to change or send, when the same name can also only read"}}, "required": ["function"]}},
    {"name": "session_list", "description": "The Shrike sessions on this PC: name, port, program, running. With more than one running, every other tool needs 'session'.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "scope_check", "description": "Is this address in scope, and which rule decided it? Sends nothing.",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
    {"name": "account_list", "description": "Saved test accounts for the active program: name, allowed hosts, whether a session check and renewal are set up. Never shows logins.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "session_check", "description": "Sends the account's control request: is its login still alive?",
     "inputSchema": {"type": "object", "properties": {"account": {"type": "string"}}, "required": ["account"]}},
    {"name": "send_as", "description": "Send a recorded request again as one of the saved test accounts, or logged out (account='none'). Shrike puts the login in; you never see it. "
     "path, method and body replace those of the recorded request.",
     "inputSchema": {"type": "object", "properties": {"flow_id": _FLOW, "account": {"type": "string"}, "path": {"type": "string"}, "method": {"type": "string"},
                                                       "body": {"type": "string"}, "changing": _CHANGING, "body_limit": {"type": "integer"}}, "required": ["flow_id", "account"]}},
    {"name": "ab_test", "description": "The owner's recorded requests, sent as the owner and as another account, plus an invented id when the answer is a refusal. "
     "A refused write is never proof on its own: give check_flow, a GET where the owner reads the object, and Shrike reads it before and after. " + _JOB,
     "inputSchema": {"type": "object", "properties": {"flows": {"type": "string", "description": "e.g. 12, 15-18"}, "test_as": {"type": "string"}, "owner": {"type": "string"},
                                                       "anon": {"type": "boolean"}, "marker": {"type": "string", "description": "text only the owner's data holds"}, "changing": _CHANGING,
                                                       "check_flow": {"type": "integer", "description": "history id of a GET where the owner reads what the write changes"}},
                     "required": ["flows", "test_as", "owner"]}},
    {"name": "parallel_send", "description": "The same recorded request several times at the same moment, never more than the program's limit per second.",
     "inputSchema": {"type": "object", "properties": {"flow_id": _FLOW, "count": {"type": "integer"}, "account": {"type": "string"}, "changing": _CHANGING}, "required": ["flow_id", "count"]}},
    {"name": "flow_diff", "description": "Two responses compared, with times, request ids and signed addresses evened out first.",
     "inputSchema": {"type": "object", "properties": {"a": _FLOW, "b": _FLOW}, "required": ["a", "b"]}},
    {"name": "body_search", "description": "Search stored requests and responses, newest first; returns only the match and a little text around it. Answers within half a minute: "
     "if complete is false, call again with before=searched_back_to (or the lowest flow id you got). Bodies are matched with exact case.",
     "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}, "host": {"type": "string"}, "who": {"type": "string"}, "limit": {"type": "integer", "description": "max 40"},
                                                       "before": {"type": "integer", "description": "only ids below this"}},
                     "required": ["q"]}},
    {"name": "flow_label", "description": "Write down which account sent a request, or what the step was. Used in evidence files.",
     "inputSchema": {"type": "object", "properties": {"flow_id": _FLOW, "who": {"type": "string"}, "note": {"type": "string"}}, "required": ["flow_id"]}},
    {"name": "routes_uncalled", "description": "Functions, GraphQL operations and API paths that stored scripts name but nobody has called. fresh=true: only those that turned up after the first day.",
     "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}, "kind": {"type": "string"}, "fresh": {"type": "boolean"}, "limit": {"type": "integer"}}}},
    {"name": "old_vs_new", "description": "Recorded calls that change the same sensitive thing where one sent a password or code and another did not.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "passive_notes", "description": "What the automatic reading of stored traffic has noted. Observations, not findings.",
     "inputSchema": {"type": "object", "properties": {"host": {"type": "string"}, "level": {"type": "string", "enum": ["medium", "low", "info"]}, "limit": {"type": "integer"}}}},
    {"name": "coverage", "description": "Open rows of the target's coverage matrix and feature map, and what must not be tested again.",
     "inputSchema": {"type": "object", "properties": {"all": {"type": "boolean"}}}},
    {"name": "callback_new", "description": "A new callback address for one probe. Needs the tunnel to be on; the user starts it in Shrike.",
     "inputSchema": {"type": "object", "properties": {"label": {"type": "string"}}, "required": ["label"]}},
    {"name": "callback_hits", "description": "Calls that have reached a callback address (or all of them).",
     "inputSchema": {"type": "object", "properties": {"token": {"type": "string"}, "since": {"type": "number", "description": "epoch seconds"}}}},
    {"name": "report_check", "description": "Is this set of requests ready to attach to a report? Checks scope, marker, pace, senders and leftover secrets.",
     "inputSchema": {"type": "object", "properties": {"flows": {"type": "string"}}, "required": ["flows"]}},
    {"name": "evidence_export", "description": "Writes a masked evidence file from history ids and returns its path.",
     "inputSchema": {"type": "object", "properties": {"flows": {"type": "string"}, "title": {"type": "string"}}, "required": ["flows", "title"]}},
    {"name": "job_status", "description": "How a background job is going, and its result.",
     "inputSchema": {"type": "object", "properties": {"job_id": {"type": "string"}}, "required": ["job_id"]}},
    {"name": "job_stop", "description": "Stop a background job.", "inputSchema": {"type": "object", "properties": {"job_id": {"type": "string"}}, "required": ["job_id"]}},
    {"name": "pause", "description": "Pause all traffic in this session. Releasing it needs the right to use resume.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "resume", "description": "Release paused traffic. Only works if the user has allowed it in Shrike (assistant_may.resume in status).", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "program_search", "description": "Find a bug bounty program the radar knows, by name or target. Returns platform and pid for program_select.",
     "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}, "limit": {"type": "integer", "description": "max 40"}}, "required": ["q"]}},
    {"name": "program_select", "description": "Make a program the active one and read its scope from the radar. A different program pauses all traffic until the user releases it, "
     "and the rules must be confirmed again (rules_confirm).",
     "inputSchema": {"type": "object", "properties": {"platform": {"type": "string"}, "pid": {"type": "string"}}, "required": ["platform", "pid"]}},
    {"name": "scope_change", "description": "Change the active program's scope settings. Only add hosts that the program's own page lists. "
     "The user sees every change. A host the radar's list does not cover, a host in allow, and changing a marker that is already set wait for the user's yes. Exceptions can be added but not removed, strict mode turned on but not off, and the pace lowered but not raised unless the user allows it.",
     "inputSchema": {"type": "object", "properties": {
         "add": {"type": "array", "items": {"type": "string"}, "description": "hosts to add to scope: app.x.com or *.x.com"},
         "remove": {"type": "array", "items": {"type": "string"}, "description": "own additions to take away again"},
         "exclude": {"type": "array", "items": {"type": "string"}, "description": "hosts or host/path never to touch"},
         "allow": {"type": "array", "items": {"type": "string"}, "description": "third-party hosts the browser may reach in strict mode"},
         "disallow": {"type": "array", "items": {"type": "string"}}, "strict": {"type": "boolean"},
         "marker": {"type": "string", "description": "User-Agent marker, or 'X-Name: value'"}, "rate": {"type": "number", "description": "requests per second"},
         "why": {"type": "string", "description": "where the program says so; the user sees it"}}, "required": ["why"]}},
    {"name": "rules_confirm", "description": "Confirm that you have read the active program's rules on its own page. Tools cannot send before this. summary: what is forbidden or excluded, "
     "marker, pace and account rules. quotes: at least two sentences copied word for word from the rules; Shrike compares them with its copy of the page, or asks the user if it has none. "
     "max_per_second: the program's limit if it states one; Shrike slows down to it.",
     "inputSchema": {"type": "object", "properties": {"summary": {"type": "string"}, "quotes": {"type": "array", "items": {"type": "string"}}, "max_per_second": {"type": "number"}}, "required": ["summary", "quotes"]}},
]
SESSION = {"type": "string", "description": "which Shrike session: 'main' for the main one, else its name (see session_list)"}
for _t in TOOLS:
    if _t["name"] != "session_list":
        _t["inputSchema"].setdefault("properties", {})["session"] = SESSION
