"""Tests of gen-apps-page.py."""

import importlib.util
import json
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "gen_apps_page", Path(__file__).with_name("gen-apps-page.py")
)
apps_page = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(apps_page)


class Page(unittest.TestCase):
    def test_is_of_the_catalog_that_is_here(self):
        catalog = json.loads(apps_page.CATALOG.read_text())
        self.assertEqual(
            apps_page.PAGE.read_text(),
            apps_page.page(catalog),
            "run scripts/gen-apps-page.py",
        )

    def test_has_what_is_tested_apart_from_what_comes(self):
        app = {"package": "a.b", "name": "A|B", "summary": "x\ny", "version": "1"}
        soon = {"name": "Later", "category": "Games", "status": "soon"}
        says = apps_page.page({"apps": [app | {"category": "Games"}, soon]})
        self.assertIn("These 1 open-source", says)
        row = "| [A\\|B](https://f-droid.org/packages/a.b/) | x y | 1 |\n"
        self.assertIn(row, says)
        self.assertTrue(says.endswith("Not working yet: Later.\n"))


if __name__ == "__main__":
    unittest.main()
