#!/usr/bin/env python3
"""Self-tests for the workspace secret scanner."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_secrets


class CheckSecretsTest(unittest.TestCase):
    def _scan_text(self, name: str, content: str) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / name).write_text(content, encoding="utf-8")
            return check_secrets.scan(root)

    def test_detects_env_and_gateway_secrets(self):
        secret = "A1b2C3d4" * 4
        content = "\n".join([
            f'AWS_SECRET_ACCESS_KEY="{secret}"',
            f'FUDGE_S3_WRITE_SECRET_ACCESS_KEY="{secret}"',
            f'RESTIC_PASSWORD="{secret}"',
            f'HEALTHCHECKS_PING_URL_BACKUP="https://hc-ping.com/{secret}"',
            f'{{"upstream_secret_key": "{secret}", "admin_token": "{secret}"}}',
        ])
        findings = self._scan_text("secrets.env", content)
        names = {finding.split(": ", 1)[1] for finding in findings}
        self.assertEqual(names, {
            "AWS secret access key",
            "fudge S3 secret access key",
            "restic password",
            "healthchecks ping URL",
            "gateway JSON secret",
        })

    def test_detects_quoted_and_exported_signing_private_key(self):
        secret = "A1b2C3d4" * 8
        content = "\n".join([
            f'FUDGE_SIGNING_PRIVATE_KEY="{secret}"',
            f"export FUDGE_SIGNING_PRIVATE_KEY='{secret}'",
        ])
        findings = self._scan_text("env.production.sh", content)
        names = {finding.split(": ", 1)[1] for finding in findings}
        self.assertEqual(names, {"signing private key"})

    def test_detects_non_digit_restic_passphrase(self):
        content = "\n".join([
            'RESTIC_PASSWORD="correct-horse-battery-staple"',
            "export RESTIC_PASSWORD='anotherlongpassphrase'",
        ])
        findings = self._scan_text("env.production.sh", content)
        names = {finding.split(": ", 1)[1] for finding in findings}
        self.assertEqual(names, {"restic password"})

    def test_detects_role_scoped_restic_passwords(self):
        content = "\n".join([
            'RESTIC_PASSWORD_PEER="peer-correct-horse-battery-staple"',
            "export RESTIC_PASSWORD_DRILL='drill-correct-horse-battery-staple'",
            'RESTIC_PASSWORD_LIVE_TARGET="live-correct-horse-battery-staple"',
            'RESTIC_PASSWORD_COORDINATOR="coord-correct-horse-battery-staple"',
        ])
        findings = self._scan_text("env.production.sh", content)
        names = {finding.split(": ", 1)[1] for finding in findings}
        self.assertEqual(names, {"restic password"})
        self.assertEqual(len(findings), 4)

    def test_detects_generic_fudge_s3_access_key_ids(self):
        content = "\n".join([
            'FUDGE_S3_PEER_ACCESS_KEY_ID="A1b2C3d4E5f6G7h8I9j0"',
            "export FUDGE_S3_CUSTOM_ACCESS_KEY_ID='Z9y8X7w6V5u4T3s2R1q0'",
        ])
        findings = self._scan_text("env.production.sh", content)
        names = {finding.split(": ", 1)[1] for finding in findings}
        self.assertEqual(names, {"fudge S3 access key ID"})

    def test_detects_healthchecks_keys_without_hcw_prefix(self):
        content = "\n".join([
            'HEALTHCHECKS_API_KEY="abcdefghijklmnopqrstuvwx"',
            "export HEALTHCHECKS_PING_KEY='zyxwvutsrqponmlkjihgfedc'",
        ])
        findings = self._scan_text("env.production.sh", content)
        names = {finding.split(": ", 1)[1] for finding in findings}
        self.assertEqual(names, {"healthchecks api key assignment", "healthchecks ping key assignment"})

    def test_detects_aws_access_key_ids(self):
        akia = "AKIA" + "IOSFODNN7EXAMPLE"
        asia = "ASIA" + "1234567890ABCDEF"
        content = "\n".join([
            f'aws_access_key_id = "{akia}"',
            f"export AWS_ACCESS_KEY_ID='{asia}'",
        ])
        findings = self._scan_text("secrets.env", content)
        names = {finding.split(": ", 1)[1] for finding in findings}
        self.assertEqual(names, {"AWS access key ID"})

    def test_detects_ed25519_and_openssh_private_key_headers(self):
        ed25519 = "-----BEGIN " + "ED25519 PRIVATE KEY-----"
        openssh = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
        content = "\n".join([ed25519, "b3BlbnNzaA==", openssh, "b3BlbnNzaA=="])
        findings = self._scan_text("id_key", content)
        names = {finding.split(": ", 1)[1] for finding in findings}
        self.assertEqual(names, {"private key PEM"})

    def test_ignores_placeholders_and_empty_examples(self):
        content = "\n".join([
            'AWS_SECRET_ACCESS_KEY=""',
            'FUDGE_S3_WRITE_SECRET_ACCESS_KEY=""',
            'RESTIC_PASSWORD=""',
            'RESTIC_PASSWORD="e2e-invalid-restic-password"',
            'RESTIC_PASSWORD="e2e-no-digit-passphrase"',
            'RESTIC_PASSWORD="short"',
            'RESTIC_PASSWORD_PEER=""',
            'RESTIC_PASSWORD_PEER="e2e-role-passphrase"',
            'RESTIC_PASSWORD_DRILL="short"',
            'RESTIC_PASSWORD_LIVE_TARGET=""',
            'RESTIC_PASSWORD_COORDINATOR="e2e-invalid-restic-password"',
            'FUDGE_S3_WRITE_ACCESS_KEY_ID=""',
            'FUDGE_S3_PEER_ACCESS_KEY_ID=""',
            'FUDGE_S3_CUSTOM_ACCESS_KEY_ID="short"',
            'FUDGE_SIGNING_PRIVATE_KEY=""',
            'export FUDGE_SIGNING_PRIVATE_KEY="short"',
            'FUDGE_SIGNING_PRIVATE_KEY="not-a-valid-private-key"',
            'HEALTHCHECKS_API_KEY=""',
            'HEALTHCHECKS_PING_KEY="short"',
            'HEALTHCHECKS_PING_URL_BACKUP=""',
            '{"upstream_secret_key": "placeholder"}',
            'aws_access_key_id = "AKIA"',
            'aws_access_key_id = "AKIA1234567890"',
        ])
        self.assertEqual(self._scan_text("env.production.sh.example", content), [])


if __name__ == "__main__":
    unittest.main()
