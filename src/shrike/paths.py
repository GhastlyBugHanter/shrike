"""Where Shrike keeps its files, and how it starts copies of itself. Standard library only: the MCP server uses it too."""
import os

APP_PORT = 9777
PACKAGE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.dirname(PACKAGE)            # the folder that holds the package


def home():
    """The folder for settings, traffic, reports and wordlists.
    SHRIKE_HOME decides. Without it: userdata beside the code when run from a source folder, else the user's own app folder."""
    chosen = os.environ.get("SHRIKE_HOME", "").strip().strip('"')
    if chosen:
        return os.path.abspath(os.path.expanduser(chosen))
    return usual_home()


def usual_home():
    checkout = os.path.dirname(SOURCE)
    if os.path.basename(SOURCE) == "src" and os.path.isfile(os.path.join(checkout, "pyproject.toml")):
        return os.path.join(checkout, "userdata")
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return os.path.join(os.environ["LOCALAPPDATA"], "Shrike")
    return os.path.join(os.path.expanduser("~"), ".shrike")


def child_env():
    """The environment for a copy of Shrike started from this one: same files, same code."""
    env = dict(os.environ, SHRIKE_HOME=home())
    old = [p for p in env.get("PYTHONPATH", "").split(os.pathsep) if p and p != SOURCE]
    env["PYTHONPATH"] = os.pathsep.join([SOURCE] + old)
    return env


def close_folder():
    """On Linux and macOS other users of the computer could otherwise read the traffic, with its logins."""
    if os.name == "posix":
        os.umask(0o077)
        os.makedirs(home(), exist_ok=True)
        os.chmod(home(), 0o700)
