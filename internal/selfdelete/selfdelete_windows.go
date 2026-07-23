//go:build windows

package selfdelete

import (
	"os/exec"
	"syscall"
)

const (
	createNewProcessGroup = 0x00000200
	detachedProcess       = 0x00000008
)

// Remove spawns a detached shell that deletes the exe after we exit
// (a running exe can't unlink itself on Windows).
func Remove(path string) error {
	cmd := exec.Command("cmd", "/c", "ping -n 3 127.0.0.1 >nul & del /f \""+path+"\"")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNewProcessGroup | detachedProcess,
	}
	return cmd.Start()
}
