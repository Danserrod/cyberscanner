package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxHistoryBackupManifestBytes = 1024

var (
	errInvalidBackupManifest = errors.New("El manifiesto SHA256SUMS debe contener la huella de historial.db.")
	errBackupSourceChanged   = errors.New("El archivo de origen cambió durante la lectura de la copia.")
	errBackupSourceWAL       = errors.New("El archivo tiene un registro WAL asociado con datos. Usa -backup-dir para generar una copia consistente.")
	errBackupSourceJournal   = errors.New("El archivo tiene un journal SQLite activo. Usa -backup-dir para generar una copia consistente.")
)

type historyBackupInput struct {
	path         string
	expectedHash string
	info         os.FileInfo
}

func resolveHistoryBackupInput(path, expectedHash string) (historyBackupInput, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return historyBackupInput{}, fmt.Errorf("resolver la ruta de la copia: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return historyBackupInput{}, fmt.Errorf("leer la copia del historial: %w", err)
	}
	if info.IsDir() {
		manifest, err := historyBackupManifestHash(filepath.Join(path, historyBackupManifest))
		if err != nil {
			return historyBackupInput{}, err
		}
		if err := checkBackupHash(manifest, expectedHash); err != nil {
			return historyBackupInput{}, err
		}
		expectedHash = manifest
		path = filepath.Join(path, historyFilename)
		info, err = os.Stat(path)
		if err != nil {
			return historyBackupInput{}, fmt.Errorf("leer la copia del historial dentro de la carpeta: %w", err)
		}
	}
	if !info.Mode().IsRegular() {
		return historyBackupInput{}, errors.New("selecciona un archivo de copia del historial")
	}
	if err := checkBackupSourceJournals(path); err != nil {
		return historyBackupInput{}, err
	}
	return historyBackupInput{path: path, expectedHash: expectedHash, info: info}, nil
}

func checkBackupSourceJournals(path string) error {
	if err := checkBackupJournals(path); err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolver el archivo de la copia: %w", err)
	}
	if resolved != path {
		return checkBackupJournals(resolved)
	}
	return nil
}

func checkBackupJournals(path string) error {
	if err := checkBackupWAL(path); err != nil {
		return err
	}
	journalPath := path + "-journal"
	info, err := os.Stat(journalPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("consultar el journal de la copia: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errBackupSourceJournal
	}
	file, err := os.Open(journalPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("abrir el journal de la copia: %w", err)
	}
	defer file.Close()
	// SQLite invalida la cabecera al cerrar una transacción en modo PERSIST.
	var header [8]byte
	if _, err := io.ReadFull(file, header[:]); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("leer el journal de la copia: %w", err)
	}
	if header != [8]byte{} {
		return errBackupSourceJournal
	}
	return nil
}

func checkBackupWAL(path string) error {
	info, err := os.Stat(path + "-wal")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("consultar el registro WAL de la copia: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > 0 {
		return errBackupSourceWAL
	}
	return nil
}

func (input historyBackupInput) sameFile(info os.FileInfo) bool {
	return os.SameFile(input.info, info) && input.info.Size() == info.Size() && input.info.ModTime().Equal(info.ModTime())
}

func (input historyBackupInput) open() (*os.File, error) {
	file, err := os.Open(input.path)
	if err != nil {
		return nil, fmt.Errorf("abrir la copia del historial: %w", err)
	}
	info, err := file.Stat()
	if err != nil || !input.sameFile(info) {
		file.Close()
		if err != nil {
			return nil, fmt.Errorf("consultar la copia del historial: %w", err)
		}
		return nil, errBackupSourceChanged
	}
	return file, nil
}

func (input historyBackupInput) confirmUnchanged() error {
	info, err := os.Stat(input.path)
	if err != nil {
		return fmt.Errorf("consultar la copia leída: %w", err)
	}
	if !input.sameFile(info) {
		return errBackupSourceChanged
	}
	return checkBackupSourceJournals(input.path)
}

type backupFileReader struct {
	input historyBackupInput
	file  *os.File
}

func (reader backupFileReader) Read(buffer []byte) (int, error) {
	n, err := reader.file.Read(buffer)
	if errors.Is(err, io.EOF) {
		if changed := reader.input.confirmUnchanged(); changed != nil {
			return n, changed
		}
	}
	return n, err
}

func historyBackupManifestHash(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("leer el manifiesto SHA256SUMS: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxHistoryBackupManifestBytes {
		return "", errInvalidBackupManifest
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("abrir el manifiesto SHA256SUMS: %w", err)
	}
	defer file.Close()
	return readHistoryBackupManifest(file)
}

func readHistoryBackupManifest(input io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(input, maxHistoryBackupManifestBytes+1))
	if err != nil {
		return "", fmt.Errorf("leer el manifiesto SHA256SUMS: %w", err)
	}
	if len(raw) > maxHistoryBackupManifestBytes {
		return "", errInvalidBackupManifest
	}
	line := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	sum, name, found := strings.Cut(line, "  ")
	if !found || name != historyFilename {
		return "", errInvalidBackupManifest
	}
	digest, err := parseBackupHash(sum)
	if err != nil || digest == "" {
		return "", errInvalidBackupManifest
	}
	return digest, nil
}
