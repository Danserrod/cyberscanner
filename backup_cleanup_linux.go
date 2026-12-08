package main

import "os"

func removeBackupFile(path string) error {
	return os.Remove(path)
}

func replaceBackupMetadataFile(source, target string) error {
	return os.Rename(source, target)
}
