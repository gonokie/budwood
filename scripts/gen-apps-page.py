#!/usr/bin/env python3
"""Writes docs/apps.md, the apps of catalog/catalog.json for people to read.

Usage: scripts/gen-apps-page.py
"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "catalog/catalog.json"
PAGE = ROOT / "docs/apps.md"

HEAD = """\
# Tested apps

<!-- Made by scripts/gen-apps-page.py from catalog/catalog.json. -->

These {count} open-source apps were opened and used for a short while with budwood,
each in the version named here. The budwood app offers them, unmodified, from
[F-Droid](https://f-droid.org). Not all that they do was tried: please
[report](https://github.com/gonokie/budwood/issues) what does not work.

Others can be installed too, after a warning. They may work, but nobody has
checked them.
"""


def cell(text):
    """`text` as it can be in a table."""
    return re.sub(r"([\\|<>*_\[\]`])", r"\\\1", " ".join(text.split()))


def row(app):
    link = f"https://f-droid.org/packages/{app['package']}/"
    name, version = cell(app["name"]), cell(app["version"])
    return f"| [{name}]({link}) | {cell(app['summary'])} | {version} |\n"


def page(catalog):
    """The page for what is in `catalog`."""
    tested = [app for app in catalog["apps"] if app.get("status") != "soon"]
    soon = [app["name"] for app in catalog["apps"] if app.get("status") == "soon"]
    says = HEAD.format(count=len(tested))
    for category in sorted({app["category"] for app in tested}):
        apps = [app for app in tested if app["category"] == category]
        apps.sort(key=lambda app: app["name"].casefold())
        says += f"\n## {category}\n\n| App | What it is | Tested version |\n|---|---|---|\n"
        says += "".join(map(row, apps))
    if soon:
        says += f"\n## Coming soon\n\nNot working yet: {cell(', '.join(sorted(soon)))}.\n"
    return says


if __name__ == "__main__":
    PAGE.write_text(page(json.loads(CATALOG.read_text())))
