//go:build linux

package drill

import (
	"errors"
	"os/exec"

	"golang.org/x/sys/unix"
)

// waitLeaderThenKillGroup waits for the process-group leader to exit without
// reaping it, kills any remaining group members, and then reaps the leader.
func waitLeaderThenKillGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	pid := cmd.Process.Pid
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil && !errors.Is(err, unix.ECHILD) {
			waitErr := cmd.Wait()
			_ = killProcessGroup(pid)
			return waitErr
		}
		break
	}
	_ = killProcessGroup(pid)
	return cmd.Wait()
}
