#!/usr/bin/env python3
"""Self-tests for the dynamic Go required-test and proof enforcement logic."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_go_tests as checker


class CheckGoTestsTest(unittest.TestCase):
    def test_clean_run_passes(self):
        self.assertEqual(
            checker.evaluate({"pkg::TestA"}, {"pkg::TestA"}, {"pkg::TestA"}, set(), set(), set()),
            [],
        )

    def test_discovered_test_not_passed_fails(self):
        problems = checker.evaluate({"pkg::TestA", "pkg::TestB"}, {"pkg::TestA"}, {"pkg::TestA"}, set(), set(), set())
        joined = "; ".join(problems)
        self.assertIn("discovered Go tests did not pass", joined)
        self.assertIn("pkg::TestB", joined)

    def test_stale_and_missing_proofs_fail(self):
        problems = checker.evaluate(
            {"pkg::TestA"},
            {"pkg::TestGone", "pkg::TestB"},
            {"pkg::TestA"},
            set(),
            set(),
            set(),
        )
        joined = "; ".join(problems)
        self.assertIn("required proof entries without a test function", joined)
        self.assertIn("pkg::TestGone", joined)
        self.assertIn("required proofs did not pass", joined)
        self.assertIn("pkg::TestB", joined)

    def test_skipped_failed_and_failed_packages_fail(self):
        problems = checker.evaluate(
            {"pkg::TestA", "pkg::TestB", "pkg::TestC"},
            {"pkg::TestA"},
            {"pkg::TestA"},
            {"pkg::TestB"},
            {"pkg::TestC"},
            {"pkg"},
        )
        joined = "; ".join(problems)
        self.assertIn("skipped Go tests", joined)
        self.assertIn("failed Go tests", joined)
        self.assertIn("failed Go packages", joined)

    def test_parse_events_accepts_blank_lines(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as handle:
            handle.write("\n" + json.dumps({"Action": "pass", "Package": checker.MODULE + "/internal/x", "Test": "TestA"}) + "\n\n")
            report_path = Path(handle.name)
        try:
            passed, skipped, failed, failed_packages = checker.parse_events(report_path)
        finally:
            report_path.unlink(missing_ok=True)
        self.assertEqual(passed, {checker.MODULE + "/internal/x::TestA"})
        self.assertEqual((skipped, failed, failed_packages), (set(), set(), set()))

    def test_parse_events_filters_and_reports_skips_failures(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as handle:
            handle.write(json.dumps({"Action": "pass", "Package": checker.MODULE + "/internal/x", "Test": "TestA"}) + "\n")
            handle.write(json.dumps({"Action": "skip", "Package": checker.MODULE + "/internal/x", "Test": "TestB"}) + "\n")
            handle.write(json.dumps({"Action": "fail", "Package": checker.MODULE + "/internal/x", "Test": "TestC"}) + "\n")
            handle.write(json.dumps({"Action": "fail", "Package": checker.MODULE + "/internal/y"}) + "\n")
            handle.write(json.dumps({"Action": "pass", "Package": "other/module", "Test": "TestIgnored"}) + "\n")
            report_path = Path(handle.name)
        try:
            passed, skipped, failed, failed_packages = checker.parse_events(report_path)
        finally:
            report_path.unlink(missing_ok=True)
        self.assertEqual(passed, {checker.MODULE + "/internal/x::TestA"})
        self.assertEqual(skipped, {checker.MODULE + "/internal/x::TestB"})
        self.assertEqual(failed, {checker.MODULE + "/internal/x::TestC"})
        self.assertEqual(failed_packages, {checker.MODULE + "/internal/y"})

    def test_parse_events_rejects_malformed_json_line(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as handle:
            handle.write(json.dumps({"Action": "pass", "Package": checker.MODULE + "/internal/x", "Test": "TestA"}) + "\n")
            handle.write("{\"Action\": \"fail\", \"Package\": \n")
            report_path = Path(handle.name)
        try:
            with self.assertRaises(ValueError) as ctx:
                checker.parse_events(report_path)
        finally:
            report_path.unlink(missing_ok=True)
        self.assertIn("malformed go test JSON", str(ctx.exception))

    def test_parse_events_rejects_non_object_json_line(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as handle:
            handle.write("null\n")
            report_path = Path(handle.name)
        try:
            with self.assertRaises(ValueError):
                checker.parse_events(report_path)
        finally:
            report_path.unlink(missing_ok=True)

    def test_load_proofs_rejects_duplicate_entries(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            json.dump({"proofs": ["pkg::TestA", "pkg::TestA"]}, handle)
            manifest_path = Path(handle.name)
        try:
            with self.assertRaises(ValueError) as ctx:
                checker.load_proofs(manifest_path)
        finally:
            manifest_path.unlink(missing_ok=True)
        self.assertIn("duplicate", str(ctx.exception))
        self.assertIn("pkg::TestA", str(ctx.exception))

    def test_load_proofs_accepts_unique_entries(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            json.dump({"proofs": ["pkg::TestA", "pkg::TestB"]}, handle)
            manifest_path = Path(handle.name)
        try:
            self.assertEqual(checker.load_proofs(manifest_path), {"pkg::TestA", "pkg::TestB"})
        finally:
            manifest_path.unlink(missing_ok=True)

    def test_discover_tests_parses_go_test_list_output(self):
        output = "\n".join(
            [
                "TestA",
                "TestB",
                f"ok  \t{checker.MODULE}/internal/x\t0.010s",
                f"?   \t{checker.MODULE}/internal/empty\t[no test files]",
                "TestC",
                f"ok  \t{checker.MODULE}/contract\t0.020s",
                "TestIgnored",
                "ok  \tother/module/pkg\t0.030s",
            ]
        ) + "\n"
        with mock.patch.object(checker.subprocess, "check_output", return_value=output) as check_output:
            discovered = checker.discover_tests()
        check_output.assert_called_once_with(
            ["go", "test", "-list", "^Test", "-p", "1", "./..."],
            cwd=checker.ROOT,
            text=True,
        )
        self.assertEqual(
            discovered,
            {
                checker.MODULE + "/internal/x::TestA",
                checker.MODULE + "/internal/x::TestB",
                checker.MODULE + "/contract::TestC",
            },
        )

    def test_discover_tests_skips_testmain_and_rejects_unexpected_output(self):
        output = "TestMain\nTestA\n" + f"ok  \t{checker.MODULE}/internal/x\t0.010s\n"
        with mock.patch.object(checker.subprocess, "check_output", return_value=output):
            self.assertEqual(checker.discover_tests(), {checker.MODULE + "/internal/x::TestA"})
        for malformed in ("unexpected line\n", "TestA\n", "TestA\nnot a package line\n"):
            with self.subTest(malformed=malformed), \
                 mock.patch.object(checker.subprocess, "check_output", return_value=malformed):
                with self.assertRaises(ValueError):
                    checker.discover_tests()

    def test_main_fails_on_malformed_report_or_duplicate_proofs(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as handle:
            report_path = Path(handle.name)
        try:
            with mock.patch.object(checker, "load_proofs", return_value={"pkg::TestA"}), \
                 mock.patch.object(checker, "discover_tests", return_value={"pkg::TestA"}), \
                 mock.patch.object(checker, "parse_events", side_effect=ValueError("malformed go test JSON")), \
                 mock.patch.object(sys, "argv", ["check_go_tests.py", str(report_path)]), \
                 mock.patch("sys.stderr") as stderr:
                self.assertEqual(checker.main(), 1)
                self.assertIn("malformed go test JSON", "".join(call.args[0] for call in stderr.write.call_args_list))
            with mock.patch.object(checker, "load_proofs", side_effect=ValueError("duplicate entries")), \
                 mock.patch.object(sys, "argv", ["check_go_tests.py", str(report_path)]), \
                 mock.patch("sys.stderr") as stderr:
                self.assertEqual(checker.main(), 1)
                self.assertIn("duplicate entries", "".join(call.args[0] for call in stderr.write.call_args_list))
            with mock.patch.object(checker, "load_proofs", return_value={"pkg::TestA"}), \
                 mock.patch.object(checker, "parse_events", return_value=({"pkg::TestA"}, set(), set(), set())), \
                 mock.patch.object(checker, "discover_tests", side_effect=ValueError("unexpected go test -list output line")), \
                 mock.patch.object(sys, "argv", ["check_go_tests.py", str(report_path)]), \
                 mock.patch("sys.stderr") as stderr:
                self.assertEqual(checker.main(), 1)
                self.assertIn("unexpected go test -list output line", "".join(call.args[0] for call in stderr.write.call_args_list))
        finally:
            report_path.unlink(missing_ok=True)

    def test_main_returns_exit_code_for_pass_and_failure(self):
        discovered = {checker.MODULE + "/internal/x::TestA"}
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as handle:
            report_path = Path(handle.name)
        try:
            with mock.patch.object(checker, "load_proofs", return_value=discovered), \
                 mock.patch.object(checker, "discover_tests", return_value=discovered), \
                 mock.patch.object(checker, "parse_events", return_value=(discovered, set(), set(), set())), \
                 mock.patch.object(sys, "argv", ["check_go_tests.py", str(report_path)]):
                self.assertEqual(checker.main(), 0)
            with mock.patch.object(checker, "load_proofs", return_value=discovered), \
                 mock.patch.object(checker, "discover_tests", return_value=discovered), \
                 mock.patch.object(checker, "parse_events", return_value=(set(), set(), set(), set())), \
                 mock.patch.object(sys, "argv", ["check_go_tests.py", str(report_path)]):
                self.assertEqual(checker.main(), 1)
        finally:
            report_path.unlink(missing_ok=True)

    def test_main_rejects_update_flag(self):
        with mock.patch.object(sys, "argv", ["check_go_tests.py", "--update"]), mock.patch("sys.stderr") as stderr:
            self.assertEqual(checker.main(), 2)
            self.assertIn("dynamic", "".join(call.args[0] for call in stderr.write.call_args_list))

    def test_extract_failure_output_returns_failed_test_lines(self):
        pkg = checker.MODULE + "/internal/x"
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as handle:
            handle.write(json.dumps({"Action": "output", "Package": pkg, "Test": "TestA", "Output": "ok line\n"}) + "\n")
            handle.write(json.dumps({"Action": "output", "Package": pkg, "Test": "TestB", "Output": "boom: expected 1 got 2\n"}) + "\n")
            report_path = Path(handle.name)
        try:
            lines = checker.extract_failure_output(report_path, {f"{pkg}::TestB"}, set())
        finally:
            report_path.unlink(missing_ok=True)
        self.assertEqual(lines, ["boom: expected 1 got 2"])


if __name__ == "__main__":
    unittest.main()
