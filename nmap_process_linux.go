package main

import (
	"os/exec"
	"runtime"
	"syscall"
)

func runNmapProcess(cmd *exec.Cmd) error {
	// Linux entrega la señal al terminar el hilo que creó el proceso hijo.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd.Run()
}
