package sign_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func TestIsSecretEnvironmentNameTokenRules(t *testing.T) {
	t.Parallel()
	secretNames := []string{
		"PASSWORD", "DB_PASSWORD", "MYSQL_ROOT_PASSWORD", "NC_DBPASSWORD",
		"SECRET", "APP_SECRET", "CLIENT_SECRET", "MYCREDENTIAL",
		"CREDENTIAL", "TOKEN", "AUTH_TOKEN", "GITHUB_TOKEN", "TOKEN_COUNT",
		"PRIVATE_KEY", "FUDGE_SIGNING_PRIVATE_KEY",
		"API_KEY", "HEALTHCHECKS_API_KEY",
		"ACCESS_KEY", "AWS_SECRET_ACCESS_KEY",
		"PING_KEY", "HEALTHCHECKS_PING_URL", "HEALTHCHECKS_PING_URL_BACKUP",
		"FUDGE_S3_KEY", "FUDGE_S3_SECRET_KEY", "FUDGE_S3_ACCESS_KEY",
		"db_password", "Mixed_Case_Token",
	}
	for _, name := range secretNames {
		if !sign.IsSecretEnvironmentName(name) {
			t.Errorf("IsSecretEnvironmentName(%q) = false, want true", name)
		}
	}
	ordinaryNames := []string{
		"TOKENIZERS_PARALLELISM", "PASSWORDLESS", "PASSWORDLESS_LOGIN",
		"BLOCKED_PASSWORDLESS", "SECRETARY", "CREDENTIALS", "KEYBOARD",
		"MONKEY", "API_URL", "ORDINARY_SETTING", "PATH", "HOME",
		"AWS_DEFAULT_REGION", "FUDGE_S3_ENDPOINT", "PRIVATE_KEYSTORE",
		"NOT_A_TOKENIZER",
	}
	for _, name := range ordinaryNames {
		if sign.IsSecretEnvironmentName(name) {
			t.Errorf("IsSecretEnvironmentName(%q) = true, want false", name)
		}
	}
}

func TestRegisterSecretsWeakRegistryAndNoGlobalRedaction(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})

	sign.RegisterSecrets([]string{"ab", "abc", "abc", "", "abcd", "weak-long-secret-value"})
	weak := sign.WeakSecrets()
	if !slices.Equal(weak, []string{"ab", "abc", "abcd"}) {
		t.Fatalf("WeakSecrets() = %v, want [ab abc abcd]", weak)
	}
	redacted := sign.RedactDefault("short=abc four=abcd long=weak-long-secret-value")
	if strings.Contains(redacted, "weak-long-secret-value") {
		t.Fatalf("long secret not redacted: %q", redacted)
	}
	if !strings.Contains(redacted, "short=abc") {
		t.Fatalf("short secret was globally redacted: %q", redacted)
	}
	if strings.Contains(redacted, "four=abcd") || !strings.Contains(redacted, "four=[REDACTED]") {
		t.Fatalf("4-byte secret was not globally redacted: %q", redacted)
	}
	if got := sign.Redact("abc", []string{"abc"}); got != "abc" {
		t.Fatalf("explicit short secret redacted: %q", got)
	}
}

func TestSecretRegistrySnapshotRestoresIsolation(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})

	sign.RegisterSecrets([]string{"before-snapshot-secret"})
	taken := sign.SnapshotSecretRegistry()
	sign.RegisterSecrets([]string{"after-snapshot-secret", "xy"})
	if got := sign.RedactDefault("after-snapshot-secret"); got != "[REDACTED]" {
		t.Fatalf("post-snapshot secret not redacted before restore: %q", got)
	}
	sign.RestoreSecretRegistry(taken)
	if got := sign.RedactDefault("after-snapshot-secret"); got != "after-snapshot-secret" {
		t.Fatalf("restore did not remove post-snapshot secret: %q", got)
	}
	if got := sign.RedactDefault("before-snapshot-secret"); got != "[REDACTED]" {
		t.Fatalf("restore lost pre-snapshot secret: %q", got)
	}
	if weak := sign.WeakSecrets(); len(weak) != 0 {
		t.Fatalf("restore leaked weak secrets: %v", weak)
	}
}

func TestRedactionValuesFromEnvTokenNamesAndShortSecrets(t *testing.T) {
	snapshot := sign.SnapshotSecretRegistry()
	t.Cleanup(func() { sign.RestoreSecretRegistry(snapshot) })
	sign.RestoreSecretRegistry(sign.SecretRegistrySnapshot{})

	t.Setenv("TOKENIZERS_PARALLELISM", "false")
	t.Setenv("PASSWORDLESS", "true")
	t.Setenv("NC_DBPASSWORD", "short-pw-value")
	t.Setenv("APP_SECRET", "ab")
	t.Setenv("HEALTHCHECKS_API_KEY", "health-key-value")
	t.Setenv("FUDGE_S3_ACCESS_KEY", "s3-access-value")
	t.Setenv("ORDINARY_SETTING", "ordinary-value")

	values := sign.RedactionValuesFromEnv()
	joined := "\n" + strings.Join(values, "\n") + "\n"
	for _, expected := range []string{"short-pw-value", "ab", "health-key-value", "s3-access-value"} {
		if !strings.Contains(joined, "\n"+expected+"\n") {
			t.Errorf("secret env value %q missing from %v", expected, values)
		}
	}
	for _, unexpected := range []string{"false", "true", "ordinary-value"} {
		if strings.Contains(joined, "\n"+unexpected+"\n") {
			t.Errorf("ordinary env value %q treated as secret: %v", unexpected, values)
		}
	}

	sign.RegisterSecrets(values)
	if !slices.Contains(sign.WeakSecrets(), "ab") {
		t.Fatalf("short env secret not recorded as weak: %v", sign.WeakSecrets())
	}
	jsonPayload := `{"success":false,"ok":true,"password":"short-pw-value"}`
	redacted := sign.RedactDefault(jsonPayload)
	if strings.Contains(redacted, "short-pw-value") {
		t.Fatalf("env secret not redacted: %q", redacted)
	}
	if !strings.Contains(redacted, `"success":false`) || !strings.Contains(redacted, `"ok":true`) {
		t.Fatalf("JSON boolean values were corrupted: %q", redacted)
	}
}
