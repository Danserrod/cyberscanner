package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func installNewBackupFile(pending, destination string) error {
	err := unix.Renameat2(unix.AT_FDCWD, pending, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		// El llamante retira el archivo temporal tras instalar su enlace nuevo.
		return os.Link(pending, destination)
	}
	return err
}
