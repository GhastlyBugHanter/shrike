<h1 align="center"><img src="https://raw.githubusercontent.com/GhastlyBugHanter/shrike/main/docs/img/banner.png" width="100%" alt="Shrike, the bug bounty workbench for you and your AI agent. A white sculpture of a shrike with a black mask and a red eye, on a thorn branch beside a red glass beetle."></h1>

<p align="center"><b>Your agent can use every tool. It cannot leave your scope without you.</b></p>

<p align="center">
  <a href="https://github.com/GhastlyBugHanter/shrike/blob/main/LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <img alt="Python 3.12 or newer" src="https://img.shields.io/badge/python-3.12%2B-blue">
  <img alt="Windows, Linux and macOS" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey">
  <a href="https://github.com/GhastlyBugHanter/shrike/actions/workflows/tests.yml"><img alt="Tests" src="https://github.com/GhastlyBugHanter/shrike/actions/workflows/tests.yml/badge.svg"></a>
  <a href="https://glama.ai/mcp/servers/GhastlyBugHanter/shrike"><img alt="Shrike on Glama" src="https://glama.ai/mcp/servers/GhastlyBugHanter/shrike/badges/score.svg"></a>
</p>

<p align="center">
  <a href="#install"><b>Install</b></a> &nbsp;·&nbsp;
  <a href="#start-here"><b>Start here</b></a> &nbsp;·&nbsp;
  <a href="https://github.com/GhastlyBugHanter/shrike/blob/main/docs/GUIDE.md"><b>Guide</b></a> &nbsp;·&nbsp;
  <a href="#let-it-run-on-its-own"><b>Agents</b></a> &nbsp;·&nbsp;
  <a href="#security"><b>Security</b></a>
</p>

<p align="center"><img src="https://raw.githubusercontent.com/GhastlyBugHanter/shrike/main/docs/demo.gif" width="820" alt="An agent connects to Shrike and waits. You allow it. It sends four requests inside the program's scope. A host outside the scope is refused, and when the agent asks to add it, only you can answer."></p>

Everything from finding a program to packing the evidence, in one window on your own computer. Work by hand, let an agent help, or let it run on its own inside limits that you set.

> **For authorised testing only.** Use Shrike only on systems that you own or have clear permission to test, such as those in a bug bounty program's scope. Having that permission, and following the program's rules, is your responsibility. That also goes for what an agent does through Shrike. The scope and speed limits help you, but they do not give permission.

## What you can do with it

<table>
  <tr>
    <td width="84"><img src="https://raw.githubusercontent.com/GhastlyBugHanter/shrike/main/docs/img/icon-radar.png" width="60" alt=""></td>
    <td><b>Find something to test.</b><br>The scope radar tells you when programs on HackerOne, Bugcrowd, Intigriti and YesWeHack open or add scope. It can also watch a site's scripts and tell you what changed.</td>
  </tr>
  <tr>
    <td width="84"><img src="https://raw.githubusercontent.com/GhastlyBugHanter/shrike/main/docs/img/icon-traffic.png" width="60" alt=""></td>
    <td><b>See and change traffic.</b><br>Intercepting proxy with a test browser, Repeater for HTTP/1.1, HTTP/2 and WebSocket, parallel sends, Fuzzer and Decoder.</td>
  </tr>
  <tr>
    <td width="84"><img src="https://raw.githubusercontent.com/GhastlyBugHanter/shrike/main/docs/img/icon-access.png" width="60" alt=""></td>
    <td><b>Test who may see what.</b><br>Repeat one account's requests with another account's login, and see what holds and what to check by hand.</td>
  </tr>
  <tr>
    <td width="84"><img src="https://raw.githubusercontent.com/GhastlyBugHanter/shrike/main/docs/img/icon-deeper.png" width="60" alt=""></td>
    <td><b>Look deeper.</b><br>Target map, functions found in scripts, passive checks, DOM monitor, PoC pages and callback addresses for blind bugs.</td>
  </tr>
  <tr>
    <td width="84"><img src="https://raw.githubusercontent.com/GhastlyBugHanter/shrike/main/docs/img/icon-notes.png" width="60" alt=""></td>
    <td><b>Keep it in order.</b><br>Notes, leads and coverage for each program, several sessions at once, and evidence files with secrets masked.</td>
  </tr>
</table>

## What makes it different

<p align="center"><img src="https://raw.githubusercontent.com/GhastlyBugHanter/shrike/main/docs/img/scope.png" width="100%" alt="You set the limits and your agent uses the tools. Shrike sends requests that are in scope and saves them in the history. Requests outside the scope are refused, and only you can add a host."></p>

- **The scope is built in.** Choose a program and every tool stays inside it, agents too. Requests to other hosts are refused, and one speed limit covers all tools together.
- **You see your agents.** Claude Desktop, Claude Code or another assistant connects over MCP. You allow each one once, see what it did last, and can disconnect it. Passwords and keys are hidden from it, unless you turn on YOLO mode.
- **It stays with you.** Shrike listens only on your own computer, has no account and sends no statistics.
- **Instructions on every page.** Click Guide, or press F1.

## Let it run on its own

Shrike brings the tools and the limits, and an AI agent does the thinking. Connect one under **Assistant > Connect with MCP**, or use the built-in Assistant with Claude Code.

| Mode | The agent |
|---|---|
| Ask before each send | shows you every request first |
| Allowed | uses the tools and sends within your scope and speed limit, without asking |
| YOLO mode | also uses every other function of Shrike, and sees your logins |

In every mode it needs your click to test a host that the program does not list, and to delete. In YOLO mode the same goes for removing an exception, raising the speed limit and resuming paused traffic. A red number, and a desktop notice if you want it, tells you when something waits.

Before you let it run:

1. **Read the program's rules.** Many programs forbid automated testing, or limit it. Shrike cannot know that for you.
2. Set the marker and the speed limit, and add test accounts of your own.
3. Give it a goal and an end, for example: *"Test the access rules for the team pages with accounts A and B. Read only, change nothing. Stop at the first sign of another person's data. Write down what you tested, what held and what I should look at."*
4. Check every finding by hand before you report it. Agents make mistakes and sound sure about them.

### Which model

Many models refuse security work, even when it is allowed, or stop halfway. That is a nuisance when you sit beside it, and it breaks a run on its own. **For automatic work, use a model that is approved for security testing.**

- **Claude:** apply to Anthropic's [Cyber Verification Program](https://support.claude.com/en/articles/14604842). It is open to bug bounty hunters with a paid plan, and gives fewer interruptions in security work. Read what your level covers. Some refusals remain.
- **Other models:** look for the same kind of verified access.

An approved model can still make mistakes, and may not stop itself. Keep the scope tight and the speed low, use only test accounts, and do not start with YOLO mode.

## Install

Needs Python 3.12 or newer, and Chrome or Edge for the test browser.

With [uv](https://docs.astral.sh/uv/):

```
uv tool install shrike-proxy
shrike
```

With pip:

```
python -m pip install shrike-proxy
shrike
```

The package is called **shrike-proxy**. The one called only `shrike` on PyPI is not this program.

To update: `uv tool upgrade shrike-proxy`, or `python -m pip install --upgrade shrike-proxy`.

Want an icon? Click **Add shortcut** at the bottom left, or run `shrike shortcut`.

Shrike opens its own window. Closed it? Start Shrike again. It keeps running until you click **Close Shrike**. The address http://127.0.0.1:9777 alone does not work, because only windows that Shrike opened may use it.

## Start here

1. Open **Scope and rules** and choose the program you are allowed to test.
2. Read the program's rules. Enter its marker and speed limit, tick the box and save.
3. Open **Proxy** and click **Open test browser**. What you do there is saved in the history.
4. Click a request to send it to Repeater, Fuzzer or Access tests.

All instructions are in [docs/GUIDE.md](https://github.com/GhastlyBugHanter/shrike/blob/main/docs/GUIDE.md).

## Commands

| Command | What it does |
|---|---|
| `shrike` | Opens the workbench |
| `shrike --session NAME` | A second session with its own scope, history, accounts and ports |
| `shrike --no-browser` | Opens no window, but prints a link that works once |
| `shrike --no-radar` | Starts without fetching program lists |
| `shrike background on` | Keeps the radar and the code watching going when Shrike is closed (Windows). `off` stops it |
| `shrike shortcut` | Puts Shrike on the desktop and in the Start menu, or in the program menu on Linux |
| `shrike --yolo` | Starts with YOLO mode on. Read the warning on **Assistant > Connect with MCP** first |
| `shrike mcp` | MCP server for Claude and other assistants. The page **Assistant > Connect with MCP** has the settings to copy |

## Where your files are

Settings, traffic and reports are kept in one folder, never inside the program: `%LOCALAPPDATA%\Shrike` on Windows and `~/.shrike` elsewhere. Set `SHRIKE_HOME` to choose another. When you run it from its source folder, it uses `userdata` there.

The history can contain logins and personal data. **Never share that folder.** Clean up helps you mask or delete what you no longer need.

## Testing your own lab

Requests to this computer or a private network are refused, because a hostile target can point its name there. To test a lab of your own, write this in `config.ini` in the user data folder and restart:

```
[proxy]
local_targets = yes
```

## Ports

| | App | Proxy | PoC | Callback |
|---|---|---|---|---|
| Main | 9777 | 9778 | 9899 | 9898 |
| Session 1 | 9787 | 9788 | 9909 | 9908 |

## Honest limits

- Shrike is young. Burp, ZAP and the others have many more years behind them, and it has no extensions.
- It has no scanner that attacks a site by itself. The passive checks only read what you have already recorded.
- It only stops what goes through it. An agent that can also run commands on your computer can go around it.
- It cannot read a program's rules for you.

## Good to know

- This is an early version. It is made and used on Windows. The tests also pass on Linux and macOS, but it has hardly been used there.
- Callback needs [cloudflared](https://github.com/cloudflare/cloudflared). Shrike says where to put it.
- The Assistant page needs [Claude Code](https://claude.com/claude-code). Everything else works without it.

## Security

What Shrike protects, what it does not, and how to report a hole: [SECURITY.md](https://github.com/GhastlyBugHanter/shrike/blob/main/SECURITY.md).

## Work on Shrike

```
python -m pip install -e .
python tests/run_all.py
```

Built on [mitmproxy](https://mitmproxy.org). The fonts in `src/shrike/ui/fonts` have their own licences beside them.

## Licence

Copyright (C) 2026 ghastlyhanter, who is [GhastlyBugHanter](https://github.com/GhastlyBugHanter) on GitHub. Shrike is free software under the [GNU Affero General Public License, version 3](https://github.com/GhastlyBugHanter/shrike/blob/main/LICENSE). It comes without any warranty.

You may use it for paid work. If you spread a changed version, or let others use one over a network, you must share its source under the same licence. Need other terms? Open an issue. Later versions may come under other terms. A version you already have keeps its licence.
