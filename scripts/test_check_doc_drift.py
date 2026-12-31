#!/usr/bin/env python3
"""Self-tests for scripts/check_doc_drift.py."""

from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_doc_drift

REPO_ROOT = Path(__file__).resolve().parents[1]


def _write_fake_spec(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    (path / "DEFAULTS.md").write_text("# defaults\n", encoding="utf-8")
    (path / "check_traceability.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")


class DocDriftTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.truth = check_doc_drift.load_go_truth(REPO_ROOT)
        cls.reference_path = REPO_ROOT / "docs" / "reference-config.md"
        cls.reference_text = cls.reference_path.read_text(encoding="utf-8")
        try:
            cls.spec_dir = check_doc_drift.resolve_spec_dir(None, REPO_ROOT)
        except FileNotFoundError:
            cls.spec_dir = None
        cls.defaults_text = (
            (cls.spec_dir / "DEFAULTS.md").read_text(encoding="utf-8") if cls.spec_dir else None
        )

    def require_spec(self) -> Path:
        if self.spec_dir is None:
            self.skipTest("sibling spec repository not available")
        return self.spec_dir

    def test_current_docs_match_go_truth(self):
        spec_dir = self.require_spec()
        problems = check_doc_drift.check_reference_config(self.reference_text, self.truth)
        self.assertEqual(problems, [])
        problems = check_doc_drift.check_defaults_doc(self.defaults_text, self.truth, REPO_ROOT)
        self.assertEqual(problems, [])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(
                check_doc_drift.main(["--spec-dir", str(spec_dir), "--repo-root", str(REPO_ROOT)]),
                0,
            )
        self.assertIn("doc drift check passed", output.getvalue())

    def test_reference_config_missing_and_unknown_driver_fields_fail(self):
        missing_line = next(
            line for line in self.reference_text.splitlines() if line.startswith("| `host_path` |")
        )
        missing_text = self.reference_text.replace(missing_line + "\n", "")
        problems = check_doc_drift.check_reference_config(missing_text, self.truth)
        self.assertTrue(any("host_path" in problem and "missing" in problem for problem in problems), problems)

        bogus_line = "| `bogus_field` | string | Undocumented driver field. |\n"
        anchor = "| `aliases` | string[] |"
        index = self.reference_text.index(anchor)
        line_end = self.reference_text.index("\n", index) + 1
        extra_text = self.reference_text[:line_end] + bogus_line + self.reference_text[line_end:]
        problems = check_doc_drift.check_reference_config(extra_text, self.truth)
        self.assertTrue(any("bogus_field" in problem and "undocumented" in problem for problem in problems), problems)

    def test_reference_config_deadline_default_drift_fails(self):
        drifted = self.reference_text.replace("| `backup` | `30m` |", "| `backup` | `31m` |")
        self.assertNotEqual(drifted, self.reference_text)
        problems = check_doc_drift.check_reference_config(drifted, self.truth)
        self.assertTrue(any("deadlines" in problem and "backup" in problem for problem in problems), problems)

    def test_defaults_doc_value_drift_fails(self):
        self.require_spec()
        drifted = self.defaults_text.replace(
            "| Buffers | `pg_dumpall` globals capture bound | `16 MiB` |",
            "| Buffers | `pg_dumpall` globals capture bound | `4 MiB` |",
        )
        self.assertNotEqual(drifted, self.defaults_text)
        problems = check_doc_drift.check_defaults_doc(drifted, self.truth, REPO_ROOT)
        self.assertTrue(any("pg_dumpall" in problem for problem in problems), problems)

        attempts = self.defaults_text.replace("`3` attempts,", "`5` attempts,")
        self.assertNotEqual(attempts, self.defaults_text)
        problems = check_doc_drift.check_defaults_doc(attempts, self.truth, REPO_ROOT)
        self.assertTrue(any("attempts" in problem for problem in problems), problems)

        tree = self.defaults_text.replace(
            "| Manifest | Current tree manifest version | `6`",
            "| Manifest | Current tree manifest version | `5`",
        )
        self.assertNotEqual(tree, self.defaults_text)
        problems = check_doc_drift.check_defaults_doc(tree, self.truth, REPO_ROOT)
        self.assertTrue(any("tree manifest version" in problem for problem in problems), problems)

    def test_defaults_doc_missing_row_fails(self):
        self.require_spec()
        line = next(
            line for line in self.defaults_text.splitlines()
            if "Current tree manifest version" in line
        )
        drifted = self.defaults_text.replace(line + "\n", "")
        problems = check_doc_drift.check_defaults_doc(drifted, self.truth, REPO_ROOT)
        self.assertTrue(any("missing row" in problem for problem in problems), problems)

    def test_spec_dir_resolution_uses_explicit_env_and_local_fallbacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            repo_root = workspace / "fudgedr"
            repo_root.mkdir()
            local_spec = workspace / "spec"
            _write_fake_spec(local_spec)
            self.assertEqual(check_doc_drift.resolve_spec_dir(None, repo_root), local_spec.resolve())

            ci_spec = repo_root / "spec"
            _write_fake_spec(ci_spec)
            local_spec.rename(workspace / "moved-spec")
            self.assertEqual(check_doc_drift.resolve_spec_dir(None, repo_root), ci_spec.resolve())

            explicit_spec = workspace / "explicit-spec"
            _write_fake_spec(explicit_spec)
            self.assertEqual(
                check_doc_drift.resolve_spec_dir(str(explicit_spec), repo_root), explicit_spec.resolve()
            )

            env_spec = workspace / "env-spec"
            _write_fake_spec(env_spec)
            old = os.environ.get("FUDGE_SPEC_DIR")
            os.environ["FUDGE_SPEC_DIR"] = str(env_spec)
            try:
                self.assertEqual(check_doc_drift.resolve_spec_dir(None, repo_root), env_spec.resolve())
            finally:
                if old is None:
                    os.environ.pop("FUDGE_SPEC_DIR", None)
                else:
                    os.environ["FUDGE_SPEC_DIR"] = old

    def test_missing_spec_dir_fails_with_actionable_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = check_doc_drift.main(
                    ["--spec-dir", str(missing), "--repo-root", str(REPO_ROOT)]
                )
            self.assertEqual(code, 2)
            message = stderr.getvalue()
            self.assertIn("spec repository not found", message)
            self.assertIn("--spec-dir", message)


if __name__ == "__main__":
    unittest.main()
