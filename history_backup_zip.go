package main

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const sqliteBackupHeader = "SQLite format 3\x00"

var errHistoryBackupZipFormat = fmt.Errorf("%w El ZIP debe contener historial.db y SHA256SUMS en el formato de CyberScanner.", errInvalidHistoryBackup)

type historyBackupZip struct {
	file     *os.File
	database io.ReadCloser
	digest   string
}

func (backup *historyBackupZip) Close() error {
	return errors.Join(backup.database.Close(), backup.file.Close())
}

func isHistoryBackupZipName(name string) bool { return strings.EqualFold(filepath.Ext(name), ".zip") }

func openHistoryBackupZip(source, expectedHash string) (*historyBackupZip, error) {
	if !isHistoryBackupZipName(source) {
		return nil, nil
	}
	info, err := os.Stat(source)
	if err != nil || !info.Mode().IsRegular() {
		return nil, nil
	}
	file, err := os.Open(source)
	if err != nil {
		return nil, fmt.Errorf("abrir el ZIP de la copia: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			file.Close()
		}
	}()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errBackupSourceChanged
	}
	var header [len(sqliteBackupHeader)]byte
	if _, err := file.ReadAt(header[:], 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if string(header[:]) == sqliteBackupHeader {
		return nil, nil
	}
	database, digest, err := readHistoryBackupZip(file, opened.Size(), expectedHash)
	if err != nil {
		return nil, err
	}
	keep = true
	return &historyBackupZip{file: file, database: database, digest: digest}, nil
}

func readHistoryBackupZip(source io.ReaderAt, size int64, expectedHash string) (io.ReadCloser, string, error) {
	archive, err := zip.NewReader(source, size)
	if err != nil || len(archive.File) != 2 {
		return nil, "", errHistoryBackupZipFormat
	}
	var database, manifest *zip.File
	for _, entry := range archive.File {
		if !entry.Mode().IsRegular() {
			return nil, "", errHistoryBackupZipFormat
		}
		switch entry.Name {
		case historyFilename:
			database = entry
		case historyBackupManifest:
			manifest = entry
		}
	}
	if database == nil || manifest == nil || database.Method != zip.Store ||
		database.CompressedSize64 != database.UncompressedSize64 || database.UncompressedSize64 > uint64(size) ||
		manifest.UncompressedSize64 > maxHistoryBackupManifestBytes {
		return nil, "", errHistoryBackupZipFormat
	}
	checksums, err := manifest.Open()
	if err != nil {
		return nil, "", errInvalidBackupManifest
	}
	digest, readErr := readHistoryBackupManifest(checksums)
	if err := errors.Join(readErr, checksums.Close()); err != nil {
		return nil, "", errInvalidBackupManifest
	}
	if err := checkBackupHash(digest, expectedHash); err != nil {
		return nil, "", err
	}
	reader, err := database.Open()
	if err != nil {
		return nil, "", errHistoryBackupZipFormat
	}
	return reader, digest, nil
}
