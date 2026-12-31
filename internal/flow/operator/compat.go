package operator

import (
	"github.com/fudgedr-project/fudgedr/internal/flow/backup"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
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
