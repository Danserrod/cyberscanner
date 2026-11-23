package main

import "os"

func removeBackupFile(path string) error {
	return os.Remove(path)
}
