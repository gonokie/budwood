"""The Android commands in docs/android.md are the ones its recordings type.

Every command in a code block of docs/android.md's "Run Android's programs"
section must be typed by a tape in docs/demo, and
every command those tapes type must be in the page, so the recordings
show exactly what readers run.
"""

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SECTION = "## Run Android's programs"
# The tapes that record the section; demo.tape is the opening overview.
TAPES = ("linker64.tape", "toybox.tape", "dalvikvm64.tape")


def page_commands(page):
    section = page.split(SECTION, 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"```sh\n(.*?)```", section, re.S)
    return [line for block in blocks for line in block.splitlines() if line.strip()]


def tape_commands(tape):
    """The commands a tape types where it shows them, without comments."""
    commands, hidden = [], False
    for line in tape.splitlines():
        if line in ("Hide", "Show"):
            hidden = line == "Hide"
            continue
        match = re.fullmatch(r'Type (?:"(.*)"|`(.*)`)', line)
        if match and not hidden:
            text = match.group(1) or match.group(2)
            if not text.startswith("#"):
                commands.append(text)
    return commands


class DemoCommands(unittest.TestCase):
    def test_parsing(self):
        tape = 'Hide\nType "secret"\nShow\nType "# note"\nType "ls"\nType `a "b"`\nEnter'
        self.assertEqual(tape_commands(tape), ["ls", 'a "b"'])
        page = f"{SECTION}\n```sh\none\n\ntwo\n```\n## Next\n```sh\nno\n```"
        self.assertEqual(page_commands(page), ["one", "two"])

    def test_page_matches_recordings(self):
        page = page_commands((REPO / "docs/android.md").read_text())
        typed = [
            command
            for name in TAPES
            for command in tape_commands((REPO / "docs/demo" / name).read_text())
        ]
        self.assertTrue(page)
        self.assertEqual(page, typed)


if __name__ == "__main__":
    unittest.main()
