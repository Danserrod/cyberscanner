package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	recoveryOriginFile = "origen.json"
	maxRecoveryOrigin  = 64 << 10
	recoveryLabelFile  = "nombre.txt"
	recoveryNamesLock  = "nombres.lock"
	maxRecoveryLabel   = 80
)

var errInvalidRecoveryLabel = errors.New("El nombre de la copia admite hasta 80 caracteres de texto.")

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
	data, err := json.Marshal(origin)
	if err != nil {
		return err
	}
	return saveRecoveryMetadata(folder, recoveryOriginFile, append(data, '\n'), false)
}

func saveRecoveryMetadata(folder, name string, data []byte, replace bool) error {
	pending, err := os.CreateTemp(folder, "recuperacion-*.pendiente")
	if err != nil {
		return err
	}
	defer removeBackupFile(pending.Name())
	if _, err := pending.Write(data); err != nil {
		pending.Close()
		return err
	}
	if err := errors.Join(pending.Sync(), pending.Close()); err != nil {
		return err
	}
	target := filepath.Join(folder, name)
	if replace {
		return replaceBackupMetadataFile(pending.Name(), target)
	}
	return installNewBackupFile(pending.Name(), target)
}

func readRecoveryMetadata(folder, name string, limit int64) []byte {
	name = filepath.Join(folder, name)
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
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
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil
	}
	return data
}

func readRecoveryOrigin(folder string) *recoveryOrigin {
	data := readRecoveryMetadata(folder, recoveryOriginFile, maxRecoveryOrigin)
	var origin recoveryOrigin
	if err := json.Unmarshal(data, &origin); err != nil || origin.SchemaVersion != 1 || origin.Name == "" ||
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

func parseRecoveryLabel(value string) (string, error) {
	value = strings.TrimSpace(value)
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > maxRecoveryLabel || strings.ContainsFunc(value, unicode.IsControl) {
		return "", errInvalidRecoveryLabel
	}
	return value, nil
}

func (entry *recoveryEntry) loadMetadata() {
	entry.Origin = readRecoveryOrigin(entry.Folder)
	entry.Label = readRecoveryLabel(entry.Folder)
}

func readRecoveryLabel(folder string) string {
	data := readRecoveryMetadata(folder, recoveryLabelFile, maxRecoveryLabel*utf8.UTFMax)
	label, _ := parseRecoveryLabel(string(data))
	return label
}
