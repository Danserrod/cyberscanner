package main

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func installNewBackupFile(pending, destination string) error {
	from, err := windowsBackupPath(pending)
	if err != nil {
		return err
	}
	to, err := windowsBackupPath(destination)
	if err != nil {
		return err
	}
	return windows.MoveFile(from, to)
}

func windowsBackupPath(path string) (*uint16, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`) {
		return windows.UTF16PtrFromString(path)
	}
	if strings.HasPrefix(path, `\\`) {
		return windows.UTF16PtrFromString(`\\?\UNC\` + path[2:])
	}
	return windows.UTF16PtrFromString(`\\?\` + path)
}
