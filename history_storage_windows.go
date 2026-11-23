package main

import (
	"errors"
	"strings"

	"golang.org/x/sys/windows"
)

func volumeFull(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) || errors.Is(err, windows.ERROR_HANDLE_DISK_FULL)
}

func volumeAvailableBytes(dir string) (uint64, error) {
	// GetDiskFreeSpaceEx exige la barra final para una carpeta de red.
	if !strings.HasSuffix(dir, "\\") {
		dir += "\\"
	}
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var available uint64
	err = windows.GetDiskFreeSpaceEx(path, &available, nil, nil)
	return available, err
}
