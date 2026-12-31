package drill

import (
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/restore"
)

type (
	Runtime             = core.Runtime
	CleanupRequest      = core.CleanupRequest
	CleanupPendingError = core.CleanupPendingError
	PeerLease           = core.PeerLease
	RestoreOptions      = restore.RestoreOptions
	RestoreResult       = restore.RestoreResult
)
