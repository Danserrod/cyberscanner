package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const nmapWatchArg = "--internal-nmap-group"

func runNmapWatchMode() bool {
	if len(os.Args) != 2 || os.Args[1] != nmapWatchArg {
		return false
	}
	if err := watchNmapGroup(); err != nil {
		log.Fatal(err)
	}
	return true
}

func watchNmapGroup() error {
	if syscall.Getpgrp() != os.Getpid() {
		return errors.New("el supervisor de Nmap necesita un grupo de procesos propio")
	}
	lifetime := os.NewFile(3, "cyberscanner-parent")
	ready := os.NewFile(4, "cyberscanner-ready")
	defer lifetime.Close()
	defer ready.Close()
	for _, pipe := range []*os.File{lifetime, ready} {
		info, err := pipe.Stat()
		if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
			return errors.New("faltan los canales internos de CyberScanner")
		}
	}
	if _, err := ready.Write([]byte{1}); err == nil {
		ready.Close()
		_, _ = io.Copy(io.Discard, lifetime)
	}
	// El fin del canal indica que el padre cerró o perdió el descriptor.
	// El grupo incluye solo este supervisor y los procesos de esta ejecución.
	return syscall.Kill(0, syscall.SIGKILL)
}

func startNmapWatch() (*exec.Cmd, *os.File, error) {
	lifeReader, lifeWriter, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	defer lifeReader.Close()
	readyReader, readyWriter, err := os.Pipe()
	if err != nil {
		lifeWriter.Close()
		return nil, nil, err
	}
	defer readyReader.Close()
	defer readyWriter.Close()
	watch := exec.Command("/proc/self/exe", nmapWatchArg)
	watch.ExtraFiles = []*os.File{lifeReader, readyWriter}
	watch.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := watch.Start(); err != nil {
		lifeWriter.Close()
		return nil, nil, err
	}
	readyWriter.Close()
	err = readyReader.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err == nil {
		var ready [1]byte
		_, err = io.ReadFull(readyReader, ready[:])
		if err == nil && ready[0] != 1 {
			err = errors.New("respuesta inesperada del supervisor de Nmap")
		}
	}
	if err != nil {
		lifeWriter.Close()
		watch.Process.Kill()
		watch.Wait()
		return nil, nil, err
	}
	return watch, lifeWriter, nil
}

func runNmapProcess(cmd *exec.Cmd) error {
	watch, lifetime, err := startNmapWatch()
	if err != nil {
		return fmt.Errorf("preparar el grupo de Nmap: %w", err)
	}
	defer func() {
		lifetime.Close()
		watch.Wait()
	}()
	group := watch.Process.Pid
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: group}
	if cmd.Cancel != nil {
		cmd.Cancel = func() error {
			if err := syscall.Kill(-group, syscall.SIGKILL); err != syscall.ESRCH {
				return err
			}
			return os.ErrProcessDone
		}
	}
	return cmd.Run()
}
