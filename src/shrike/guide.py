"""Makes docs/GUIDE.md from the texts in the Guide panel, so there is one place to edit: python -m shrike.guide"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def texts():
    with open(os.path.join(HERE, "ui", "guide.json"), encoding="utf-8") as f:
        return json.load(f)


def markdown():
    out = ['<h1 align="center"><img src="img/head-guide.png" width="100%" alt="Shrike guide"></h1>', "", "The same instructions are in the program: click **Guide** in the top bar, or press F1.", ""]
    for g in texts().values():
        out += ["## " + g["title"], "", g["what"], ""]
        for part in g["how"]:
            out += ["### " + part["title"], ""] + ["%d. %s" % (i, s) for i, s in enumerate(part["steps"], 1)] + [""]
        if g.get("words"):
            out += ["### What the results mean", ""] + ["- **%s**: %s" % (w, m) for w, m in g["words"]] + [""]
        out += ["### Good to know", ""] + ["- " + s for s in g["know"]] + [""]
    return "\n".join(out)


if __name__ == "__main__":
    path = os.path.join(HERE, "..", "..", "docs", "GUIDE.md")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(markdown())
    print("Wrote " + os.path.abspath(path))
