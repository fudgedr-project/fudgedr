//go:build !linux

package drill

import "os/exec"

// waitLeaderThenKillGroup waits for the process-group leader to exit, kills any
// remaining group members, and relies on Wait to reap the leader.
func waitLeaderThenKillGroup(cmd *exec.Cmd) error {
	waitErr := cmd.Wait()
	if cmd.Process != nil {
		_ = killProcessGroup(cmd.Process.Pid)
	}
	return waitErr
}
