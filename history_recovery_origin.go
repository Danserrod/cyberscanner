package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	recoveryOriginFile = "origen.json"
	maxRecoveryOrigin  = 64 << 10
)

type recoveryOrigin struct {
	SchemaVersion int    `json:"schema_version"`
	Name          string `json:"filename"`
	SHA256        string `json:"sha256"`
}

func recoveryOriginName(name string) string {
	base := path.Base(strings.ReplaceAll(name, "\\", "/"))
	if base == "." || base == "/" || base == ".." {
		return ""
	}
	return base
}

func saveRecoveryOrigin(folder string, origin recoveryOrigin) error {
	pending, err := os.CreateTemp(folder, "origen-*.pendiente")
	if err != nil {
		return err
	}
	defer removeBackupFile(pending.Name())
	writeErr := json.NewEncoder(pending).Encode(origin)
	if err := errors.Join(writeErr, pending.Close()); err != nil {
		return err
	}
	return os.Rename(pending.Name(), filepath.Join(folder, recoveryOriginFile))
}

func readRecoveryOrigin(folder string) *recoveryOrigin {
	name := filepath.Join(folder, recoveryOriginFile)
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxRecoveryOrigin {
		return nil
	}
	file, err := os.Open(name)
	if err != nil {
		return nil
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil
	}
	decoder := json.NewDecoder(io.LimitReader(file, maxRecoveryOrigin))
	var origin recoveryOrigin
	if err := decoder.Decode(&origin); err != nil || origin.SchemaVersion != 1 || origin.Name == "" ||
		origin.Name != recoveryOriginName(origin.Name) {
		return nil
	}
	digest, err := parseBackupHash(origin.SHA256)
	if err != nil || digest == "" {
		return nil
	}
	origin.SHA256 = digest
	return &origin
}
