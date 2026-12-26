"""shrike             the workbench
shrike mcp         the MCP server for Claude and other assistants
shrike radar ...   the scope radar on the command line
shrike background on | off | status | run   radar and code watching while Shrike is closed
shrike shortcut    an icon on the desktop and in the Start menu, or in the program menu on Linux
shrike --version"""
import os
import sys


def _instance(argv):
    """--session NAME (or --instance NAME) must be known before anything decides where its files live."""
    for i, a in enumerate(argv):
        for flag in ("--session", "--instance"):
            if a == flag and i + 1 < len(argv):
                return argv[i + 1]
            if a.startswith(flag + "="):
                return a.split("=", 1)[1]
    return ""


def _home(argv):
    for i, a in enumerate(argv):
        if a == "--home" and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith("--home="):
            return a.split("=", 1)[1]
    return ""


def main():
    first = sys.argv[1] if len(sys.argv) > 1 else ""
    if first == "--version":
        from shrike import __version__
        print("shrike " + __version__)
        return
    if _home(sys.argv[1:]):                     # Windows starts it without the settings of your own window
        os.environ["SHRIKE_HOME"] = _home(sys.argv[1:])
    if first == "shortcut":
        from shrike import shortcut
        try:
            print("Made:\n" + "\n".join(shortcut.make()))
        except RuntimeError as e:
            sys.exit(str(e))
        return
    if first == "mcp":
        from shrike.chat.mcp_server import main as run
        run()
        return
    if first == "background":
        if sys.stdout is None:
            sys.stdout = sys.stderr = open(os.devnull, "w")
        from shrike.background import main as run
        sys.exit(run(sys.argv[2:]))
    if first == "radar":
        del sys.argv[1]
        from shrike.radar.__main__ import main as run
        sys.exit(run())
    name = _instance(sys.argv[1:])
    if name:
        os.environ["SHRIKE_INSTANCE"] = name
    from shrike.app import main as run
    run()


if __name__ == "__main__":
    main()
