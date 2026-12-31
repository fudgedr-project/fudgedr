package operator

import (
	"github.com/fudgedr/fudgedr/internal/flow/backup"
	"github.com/fudgedr/fudgedr/internal/flow/core"
	"github.com/fudgedr/fudgedr/internal/flow/restore"
)

type (
	Runtime        = core.Runtime
	BackupOptions  = backup.BackupOptions
	BackupResult   = backup.BackupResult
	PruneOptions   = backup.PruneOptions
	PruneResult    = backup.PruneResult
	VerifyResult   = backup.VerifyResult
	RestoreOptions = restore.RestoreOptions
	RestoreResult  = restore.RestoreResult
)
