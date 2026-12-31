#!/usr/bin/env python3
"""Self-tests for scripts/e2e_credentials.py."""

from __future__ import annotations

import io
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "e2e"))
import e2e_credentials as creds
import harness.session as session_mod


class E2ECredentialsTest(unittest.TestCase):
    def _clean_env(self) -> dict[str, str]:
        return {k: v for k, v in os.environ.items() if not k.startswith("FUDGE_E2E_")}

    def _run(self, argv: list[str], env: dict[str, str] | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        target_env = self._clean_env() if env is None else env
        with mock.patch.dict(os.environ, target_env, clear=True):
            with redirect_stdout(out), redirect_stderr(err):
                code = creds.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _make_ssh_key(self, directory: Path) -> Path:
        key = directory / "id_ed25519"
        key.write_text("dummy-key\n", encoding="utf-8")
        key.chmod(0o600)
        return key

    def test_init_creates_0600_template_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "e2e.env"
            code, out, err = self._run(["init", "--path", str(path)])
            self.assertEqual(code, 0, err)
            self.assertIn("Initialized 0600", out)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

            code2, _, err2 = self._run(["init", "--path", str(path)])
            self.assertEqual(code2, 1)
            self.assertIn("already exists", err2)

    def test_init_from_session_migrates_without_leaking_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = self._make_ssh_key(root)
            session = root / "SESSION.md"
            secret_canary = "super-secret-access-canary-999"
            session.write_text(
                "\n".join([
                    "100.64.0.1 - test host a hostname node-a",
                    "100.64.0.2 - test host b hostname node-b",
                    "100.64.0.3 - test host c hostname node-c",
                    "100.64.0.4 - test host d hostname node-d",
                    "access key my-key-id",
                    f"access secret {secret_canary}",
                    "endpoint https://s3.example.test/",
                    "bucket fudge-e2e-bucket",
                    "healthchecks api key hc-api-canary-999",
                    "healthchecks ping key hc-ping-canary-999",
                ]) + "\n",
                encoding="utf-8",
            )
            target = root / "e2e.env"
            code, out, err = self._run([
                "init", "--path", str(target),
                "--from-session", str(session),
                "--ssh-key", str(key),
            ])
            self.assertEqual(code, 0, err)
            self.assertNotIn(secret_canary, out)
            self.assertNotIn(secret_canary, err)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

            code_chk, out_chk, err_chk = self._run(["check", "--path", str(target)])
            self.assertEqual(code_chk, 0, err_chk)
            self.assertIn("hosts=4, groups=1", out_chk)
            self.assertNotIn(secret_canary, out_chk)

    def test_check_fails_on_loose_permissions_scope_mismatch_and_three_hosts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = self._make_ssh_key(root)
            target = root / "e2e.env"
            secret_canary = "canary-secret-never-print"
            target.write_text(
                "\n".join([
                    "FUDGE_E2E_S3_ACCESS_KEY=ak",
                    f"FUDGE_E2E_S3_ACCESS_SECRET={secret_canary}",
                    "FUDGE_E2E_S3_ENDPOINT=https://s3.example.test",
                    "FUDGE_E2E_S3_BUCKET=bucket-a",
                    "FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET=bucket-b",
                    "FUDGE_E2E_EXPECTED_S3_ENDPOINT=https://s3.example.test",
                    "FUDGE_E2E_HOSTS=root@100.64.0.1,root@100.64.0.2,root@100.64.0.3",
                    f"FUDGE_E2E_SSH_KEY={key}",
                ]) + "\n",
                encoding="utf-8",
            )
            target.chmod(0o644)
            code, out, err = self._run(["check", "--path", str(target), "--tier", "live"])
            self.assertEqual(code, 1)
            self.assertNotIn(secret_canary, out + err)
            self.assertIn("0644", err)
            self.assertIn("does not match FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", err)
            self.assertIn("missing or placeholder FUDGE_E2E_HEALTHCHECKS_API_KEY", err)
            self.assertIn("missing or placeholder FUDGE_E2E_HEALTHCHECKS_PING_KEY", err)
            self.assertIn("4-host", err)

    def test_fix_repairs_mode_legacy_lines_duplicates_and_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = self._make_ssh_key(root)
            target = root / "e2e.env"
            target.write_text(
                "\n".join([
                    "100.64.0.1 - test host a",
                    "100.64.0.2 - test host b",
                    "100.64.0.3 - test host c",
                    "100.64.0.4 - test host d",
                    "access key old-key",
                    "FUDGE_E2E_S3_ACCESS_KEY=new-key",
                    "access secret secret-val",
                    "endpoint https://s3.example.test/",
                    "bucket fudge-e2e",
                    "healthchecks api key hc-api-val",
                    "healthchecks ping key hc-ping-val",
                    f"FUDGE_E2E_SSH_KEY={key}",
                ]) + "\n",
                encoding="utf-8",
            )
            target.chmod(0o644)
            code, out, err = self._run(["fix", "--path", str(target), "--sync-expected-scope"])
            self.assertEqual(code, 0, err)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertIn("Repaired", out)
            self.assertIn("E2E credentials check passed", out)
            self.assertNotIn("secret-val", out + err)

            text = target.read_text(encoding="utf-8")
            self.assertIn("FUDGE_E2E_S3_ACCESS_KEY=new-key", text)
            self.assertIn("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET=fudge-e2e", text)
            self.assertIn("FUDGE_E2E_EXPECTED_S3_ENDPOINT=https://s3.example.test", text)
            self.assertNotIn("test host a", text)

    def test_shared_parser_handles_quotes_export_legacy_duplicates_bad_lines_and_hosts(self):
        self.assertIs(creds.parse_credentials_text, session_mod.parse_credentials_text)
        self.assertFalse(hasattr(creds, "parse_file_lines"))
        text = "\n".join([
            "export FUDGE_E2E_S3_ACCESS_KEY='quoted-key'",
            'FUDGE_E2E_S3_BUCKET="bucket-a"',
            "FUDGE_E2E_S3_BUCKET=bucket-b",
            "100.64.0.1 - test host a hostname node-a",
            "100.64.0.2 - test host b",
            "access secret legacy-secret-canary",
            "not a valid line",
            "1BAD=x",
        ]) + "\n"
        parsed = session_mod.parse_credentials_text(text)
        self.assertEqual(parsed.values["FUDGE_E2E_S3_ACCESS_KEY"], "quoted-key")
        self.assertEqual(parsed.values["FUDGE_E2E_S3_BUCKET"], "bucket-b")
        self.assertEqual(parsed.values["FUDGE_E2E_S3_ACCESS_SECRET"], "legacy-secret-canary")
        self.assertEqual(parsed.duplicates, ["FUDGE_E2E_S3_BUCKET"])
        self.assertEqual(parsed.legacy_hosts, ["a=100.64.0.1#node-a", "b=100.64.0.2"])
        self.assertEqual(parsed.values["FUDGE_E2E_HOSTS"], "a=100.64.0.1#node-a,b=100.64.0.2")
        self.assertEqual(parsed.host_entries, ["a=100.64.0.1#node-a", "b=100.64.0.2"])
        self.assertEqual(len(parsed.legacy_lines), 3)
        self.assertTrue(any("expected KEY=VALUE" in bad for bad in parsed.bad_lines))
        self.assertTrue(any("invalid variable name" in bad for bad in parsed.bad_lines))
        self.assertNotIn("legacy-secret-canary", "\n".join(parsed.legacy_lines + parsed.bad_lines))

    def test_parse_credentials_file_enforces_0600_and_uses_shared_parser(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "e2e.env"
            path.write_text("export FUDGE_E2E_S3_BUCKET='b'\n", encoding="utf-8")
            path.chmod(0o644)
            with self.assertRaisesRegex(RuntimeError, "0600"):
                session_mod.parse_credentials_file(path)
            path.chmod(0o600)
            parsed = session_mod.parse_credentials_file(path)
            self.assertEqual(parsed.values["FUDGE_E2E_S3_BUCKET"], "b")

    def test_check_tier_unit_validates_file_hygiene_without_live_requirements(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = root / "empty.env"
            empty.write_text("# nothing configured yet\n", encoding="utf-8")
            empty.chmod(0o600)
            code, out, err = self._run(["check", "--path", str(empty), "--tier", "unit"])
            self.assertEqual(code, 0, err)
            self.assertIn("tier=unit", out)

            code_no_config, out_no_config, err_no_config = self._run(["check", "--tier", "unit"])
            self.assertEqual(code_no_config, 0, err_no_config)
            self.assertIn("tier=unit", out_no_config)

            bad = root / "bad.env"
            bad.write_text(
                "not a valid line\n"
                "FUDGE_E2E_S3_BUCKET=one\n"
                "FUDGE_E2E_S3_BUCKET=two\n"
                "100.64.0.1 - test host a\n",
                encoding="utf-8",
            )
            bad.chmod(0o600)
            code_bad, _, err_bad = self._run(["check", "--path", str(bad), "--tier", "unit"])
            self.assertEqual(code_bad, 1)
            self.assertIn("syntax error", err_bad)
            self.assertIn("duplicate keys", err_bad)
            self.assertIn("legacy SESSION.md syntax", err_bad)
            self.assertNotIn("FUDGE_E2E_SSH_KEY", err_bad)
            self.assertNotIn("FUDGE_E2E_HEALTHCHECKS_API_KEY", err_bad)

            bad.chmod(0o644)
            code_mode, _, err_mode = self._run(["check", "--path", str(bad), "--tier", "unit"])
            self.assertEqual(code_mode, 1)
            self.assertIn("0644", err_mode)

    def test_check_tier_outer_validates_s3_scope_and_hosts_without_live_requirements(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "e2e.env"
            target.write_text(
                "\n".join([
                    "FUDGE_E2E_S3_ACCESS_KEY=ak",
                    "FUDGE_E2E_S3_ACCESS_SECRET=canary-secret",
                    "FUDGE_E2E_S3_ENDPOINT=https://s3.example.test/",
                    "FUDGE_E2E_S3_BUCKET=bucket-a",
                    "FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET=bucket-a",
                    "FUDGE_E2E_EXPECTED_S3_ENDPOINT=https://s3.example.test",
                    "FUDGE_E2E_HOSTS=root@100.64.0.1,root@100.64.0.2",
                ]) + "\n",
                encoding="utf-8",
            )
            target.chmod(0o600)
            code, out, err = self._run(["check", "--path", str(target), "--tier", "outer"])
            self.assertEqual(code, 0, err)
            self.assertIn("tier=outer, hosts=2, groups=1", out)
            self.assertNotIn("canary-secret", out + err)

            code_live, _, err_live = self._run(["check", "--path", str(target), "--tier", "live"])
            self.assertEqual(code_live, 1)
            self.assertIn("missing or placeholder FUDGE_E2E_HEALTHCHECKS_API_KEY", err_live)
            self.assertIn("missing or placeholder FUDGE_E2E_SSH_KEY", err_live)
            self.assertIn("4-host", err_live)

            mismatch = root / "mismatch.env"
            mismatch.write_text(
                target.read_text(encoding="utf-8").replace(
                    "FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET=bucket-a",
                    "FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET=bucket-b",
                ),
                encoding="utf-8",
            )
            mismatch.chmod(0o600)
            code_mismatch, _, err_mismatch = self._run(
                ["check", "--path", str(mismatch), "--tier", "outer"]
            )
            self.assertEqual(code_mismatch, 1)
            self.assertIn("does not match FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", err_mismatch)

            one_host = root / "one.env"
            one_host.write_text(
                target.read_text(encoding="utf-8").replace(
                    "FUDGE_E2E_HOSTS=root@100.64.0.1,root@100.64.0.2",
                    "FUDGE_E2E_HOSTS=root@100.64.0.1",
                ),
                encoding="utf-8",
            )
            one_host.chmod(0o600)
            code_one, _, err_one = self._run(["check", "--path", str(one_host), "--tier", "outer"])
            self.assertEqual(code_one, 1)
            self.assertIn("at least 2", err_one)

    def test_refuses_credentials_file_inside_git_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / ".git").mkdir(parents=True)
            target = repo / "e2e.env"
            code, _, err = self._run(["init", "--path", str(target)])
            self.assertEqual(code, 1)
            self.assertIn("inside git repository", err)


if __name__ == "__main__":
    unittest.main()
