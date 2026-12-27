<h1 align="center"><img src="docs/img/head-security.png" width="100%" alt="Shrike security"></h1>

Found a security hole in Shrike itself? Please do not open a public issue. Use "Report a vulnerability" under the Security tab on GitHub.

## What Shrike protects, and what it does not

- Every server in Shrike listens on 127.0.0.1. Only the callback listener can be reached from the internet, and only while you run its tunnel.
- Other websites cannot read or press anything in Shrike: it checks the Host header and needs a header that other sites cannot send.
- Only a window that Shrike opened can use it. It holds a random key, new at every start. An assistant has another key, which opens the tools and nothing else: no answers to questions, no settings, no unmasked traffic.
- **Programs that can read your files are still trusted.** The keys lie in the user data folder, so a program that runs as you can find them. Do not run Shrike on a computer you share.
- Traffic and logins are stored unencrypted in the user data folder. On Linux and macOS only your user can open it. Encrypt the disk if the computer can be lost.
- API tokens in `config.ini` are encrypted for your Windows account. On Linux and macOS they are in clear text. A program that runs as you can still use them.
- The certificate key in `data/mitmproxy` can read the test browser's traffic. Never share it, and never install the certificate in your everyday browser.
- A request never goes to Shrike's own ports, and not to this computer or a private network unless you write `local_targets = yes` under `[proxy]` in `config.ini`. This covers Repeater, the tests and assistants, not the test browser.
- A host on your list of exceptions is refused by its Host header too, and by an address in the first line or in headers such as X-Forwarded-Host. This holds in every tool that sends and for requests that a rewrite rule or your own edit has changed. Raw requests are searched in full, body included. Shrike cannot see a host that is split, encoded or built by the target itself.
- Phone notices go through ntfy. Anyone who knows the topic name can read them, so choose a long random one.

## Assistants

- Secrets are hidden before an assistant sees traffic. The hiding is good, not perfect.
- Shrike's own Assistant cannot open settings, logins or traffic files, and asks before it opens files outside the reports folder.
- An assistant outside Shrike can do nothing until you allow it, once, on the page Connect with MCP. After that it may use the tools and send requests within your scope and speed limit. Choose Ask before each send if you want to read every request first.
- An agent is recognised by the name it gives itself. That is a help for you, not a lock: another program that can read your files could use the same name.
- **YOLO mode removes most questions.** Every connected agent may then use every function without asking, and see passwords, cookies and tokens in the clear. Text on a target's pages can trick it. It is off until you type a word, or start Shrike with `--yolo`, and ends when Shrike closes. Even then your click is needed to delete, to add a host that the program does not list, to open one in the test browser or watch its scripts, to remove an exception, to turn off strict mode, to raise the speed limit, to resume paused traffic, and to confirm rules without quotes from the program page. An agent can never answer its own questions or turn the mode on.
- **That holds for an assistant that only has Shrike's tools.** One that can also run commands or read any file on your computer can go around it, as any program can. Give such an assistant only access you would give a person.
- Shrike's own Assistant cannot write files that Claude Code reads as settings or instructions, and it ignores such files in the folder it works in. Your own Claude Code user settings still apply.
- A web search is asked about in every mode, since the words of a search leave your computer.
- Text on a target's pages may try to steer an assistant. Read what it wants to do before you click Allow.
