//go:build !windows

package edusrc

import (
	"os/exec"
	"syscall"
)

func hideWindow(cmd *exec.Cmd) {}

func killProcessTree(pid int) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}
