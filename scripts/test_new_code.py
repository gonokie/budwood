"""Tests of new_code.py: python3 -m unittest discover -s scripts"""

import io
import unittest
from pathlib import Path

import new_code

DIFF = """\
diff --git a/crates/lx/src/a.rs b/crates/lx/src/a.rs
--- a/crates/lx/src/a.rs
+++ b/crates/lx/src/a.rs
@@ -1,0 +2,3 @@
+x
+
+// comment
@@ -9 +12 @@
+y
diff --git a/crates/lx/src/gone.rs b/crates/lx/src/gone.rs
--- a/crates/lx/src/gone.rs
+++ /dev/null
@@ -1 +0,0 @@
-z
diff --git a/crates/lx/src/b.rs b/crates/lx/src/b.rs
--- a/crates/lx/src/b.rs
+++ b/crates/lx/src/b.rs
@@ -3,0 +4,0 @@
"""


def files(texts):
    return lambda path: texts[path]


def lines(numbers, text="code"):
    """A file whose given lines (from 1) hold code, and the rest blank."""
    return "\n".join(text if n in numbers else "" for n in range(1, max(numbers) + 1))


class AddedLines(unittest.TestCase):
    def test_hunks_give_the_new_side_line_numbers(self):
        self.assertEqual(new_code.added_lines(DIFF), {"crates/lx/src/a.rs": {2, 3, 4, 12}})

    def test_a_hunk_without_a_count_is_one_line(self):
        diff = "+++ b/f.rs\n@@ -5 +7 @@\n+a\n"
        self.assertEqual(new_code.added_lines(diff), {"f.rs": {7}})


class Core(unittest.TestCase):
    def test_test_directories_and_other_files_are_not_core(self):
        self.assertTrue(new_code.is_core_file("crates/lx/src/mm.rs"))
        self.assertTrue(new_code.is_core_file("scripts/check.sh"))
        self.assertFalse(new_code.is_core_file("crates/budwood/tests/guests.rs"))
        self.assertFalse(new_code.is_core_file("crates/budwood/benches/syscall.rs"))
        self.assertFalse(new_code.is_core_file("scripts/test_new_code.py"))
        self.assertFalse(new_code.is_core_file("README.md"))

    def test_code_lines(self):
        for line in ["x = 1", "  }", "fn f() {"]:
            self.assertTrue(new_code.is_code(line), line)
        for line in ["", "   ", "// c", "/// doc", "# c", "/* c", " * c"]:
            self.assertFalse(new_code.is_code(line), line)

    def test_the_inline_test_module_and_what_follows_are_not_new_code(self):
        text = "fn a() {}\n\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n"
        diff = "+++ b/crates/lx/src/a.rs\n@@ -0,0 +1,6 @@\n"
        new = new_code.NewCode.from_diff(diff, files({"crates/lx/src/a.rs": text}))
        self.assertEqual(new.lines, {"crates/lx/src/a.rs": {1}})

    def test_blank_and_comment_lines_are_dropped(self):
        new = new_code.NewCode.from_diff(DIFF, files({"crates/lx/src/a.rs": lines({2, 12})}))
        self.assertEqual(new.lines, {"crates/lx/src/a.rs": {2, 12}})
        self.assertEqual(new.count(), 2)

    def test_paths_limit_the_files(self):
        diff = "+++ b/crates/lx/src/a.rs\n@@ -0,0 +1 @@\n+++ b/crates/hvf/src/b.rs\n@@ -0,0 +1 @@\n"
        read = files({"crates/lx/src/a.rs": "a", "crates/hvf/src/b.rs": "b"})
        new = new_code.NewCode.from_diff(diff, read, ["crates/lx/src"])
        self.assertEqual(new.lines, {"crates/lx/src/a.rs": {1}})


class Lcov(unittest.TestCase):
    def test_lines_are_covered_if_any_record_ran_them(self):
        text = (
            "SF:/repo/crates/lx/src/a.rs\nDA:1,0\nDA:2,3\nDA:1,1\nend_of_record\n"
            "SF:crates/lx/src/b.rs\nDA:5,0\nend_of_record\n"
        )
        self.assertEqual(
            new_code.lcov_lines(text, Path("/repo")),
            {"crates/lx/src/a.rs": {1: True, 2: True}, "crates/lx/src/b.rs": {5: False}},
        )


def many(count, path="a.rs"):
    return new_code.NewCode({path: set(range(1, count + 1))})


class Coverage(unittest.TestCase):
    def test_only_instrumented_lines_count(self):
        new = many(30)
        covered = {"a.rs": {n: n <= 20 for n in range(1, 26)}}  # 20 of 25
        result = new_code.coverage_gate(new, covered)
        self.assertTrue(result.passed, result.summary)
        self.assertIn("80.0% of 25", result.summary)

    def test_under_80_percent_fails_with_the_uncovered_lines(self):
        covered = {"a.rs": {n: n <= 19 for n in range(1, 25)}}  # 19 of 24
        result = new_code.coverage_gate(many(24), covered)
        self.assertFalse(result.passed)
        self.assertEqual(result.lines, [("a.rs", n) for n in range(20, 25)])

    def test_fewer_than_20_lines_are_not_gated(self):
        covered = {"a.rs": {n: False for n in range(1, 20)}}
        self.assertTrue(new_code.coverage_gate(many(19), covered).passed)
        covered = {"a.rs": {n: False for n in range(1, 21)}}
        self.assertFalse(new_code.coverage_gate(many(20), covered).passed)

    def test_nothing_coverable_passes(self):
        self.assertTrue(new_code.coverage_gate(many(50), {}).passed)


class Duplication(unittest.TestCase):
    REPORT = {
        "duplicates": [
            {
                "firstFile": {"name": "./a.rs", "start": 1, "end": 2},
                "secondFile": {"name": "b.rs", "start": 10, "end": 11},
            }
        ]
    }

    def test_both_sides_of_a_clone_are_duplicated(self):
        self.assertEqual(new_code.jscpd_ranges(self.REPORT), {"a.rs": [(1, 2)], "b.rs": [(10, 11)]})

    def test_over_3_percent_fails(self):
        ranges = new_code.jscpd_ranges(self.REPORT)
        result = new_code.duplication_gate(many(66), ranges)  # 2 of 66: 3.03%
        self.assertFalse(result.passed)
        self.assertEqual(result.lines, [("a.rs", 1), ("a.rs", 2)])
        self.assertTrue(new_code.duplication_gate(many(67), ranges).passed)  # 2.99%

    def test_fewer_than_20_lines_are_not_gated(self):
        ranges = {"a.rs": [(1, 19)]}
        self.assertTrue(new_code.duplication_gate(many(19), ranges).passed)


class Report(unittest.TestCase):
    def test_a_failure_annotates_its_lines(self):
        out = io.StringIO()
        new_code.report(new_code.Result(False, "bad", [("a.rs", 3)], "Not covered"), out)
        self.assertEqual(out.getvalue(), "bad\n::error file=a.rs,line=3::Not covered\n")

    def test_a_pass_annotates_nothing(self):
        out = io.StringIO()
        new_code.report(new_code.Result(True, "good", [("a.rs", 3)], "x"), out)
        self.assertEqual(out.getvalue(), "good\n")


if __name__ == "__main__":
    unittest.main()
