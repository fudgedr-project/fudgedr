package contract

import (
	"os"
	"path/filepath"
)

const sshRepoFailStub = `#!/bin/sh
case "$*" in
  *repo-probe*) printf 'restic repository probe failed: repository does not exist\n' >&2; exit 1 ;;
esac
exit 0
`

func createSharedStubs(dir, helperBinary string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := os.ReadFile(helperBinary)
	if err != nil {
		return err
	}
	for _, name := range []string{
		"restic", "docker", "sha256sum", "stat", "chown", "install", "ssh-keygen", "uncloudd",
		"systemctl", "systemd-run", "uc", "ssh",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dir, "ssh-repo-fail"), []byte(sshRepoFailStub), 0o755)
}
