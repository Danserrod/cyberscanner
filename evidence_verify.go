package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"unicode"
)

const (
	maxEvidenceZipUpload   = 20 << 20
	maxEvidenceZipExpanded = 128 << 20
	maxEvidenceZipEntries  = 32
	maxEvidenceManifest    = 16 << 10
)

var (
	errEvidenceNotZip          = errors.New("El archivo no es un ZIP válido.")
	errEvidenceZipLimit        = errors.New("El ZIP supera el límite de archivos o de tamaño descomprimido.")
	errEvidenceZipEntry        = errors.New("El ZIP contiene una entrada repetida o un nombre de archivo no válido.")
	errEvidenceManifestMissing = errors.New("El ZIP debe incluir el manifiesto hashes.sha256.")
	errEvidenceManifestInvalid = errors.New("El manifiesto hashes.sha256 está dañado o tiene un formato no válido.")
)

type evidenceZipCheck struct {
	Files []evidenceZipFileCheck `json:"files"`
	Valid bool                   `json:"valid"`
}

type evidenceZipFileCheck struct {
	Name     string `json:"name"`
	Expected string `json:"expected_sha256,omitempty"`
	Actual   string `json:"actual_sha256,omitempty"`
	Status   string `json:"status"`
}

func safeEvidenceName(name string) bool {
	return name != "." && len(name) <= 256 && fs.ValidPath(name) && !strings.ContainsAny(name, `\:`) &&
		!strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

type cancellableEvidenceReader struct {
	ctx   context.Context
	input io.ReaderAt
}

func (reader cancellableEvidenceReader) ReadAt(buffer []byte, offset int64) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.input.ReadAt(buffer, offset)
}

func checkEvidenceZip(ctx context.Context, input io.ReaderAt, size int64) (evidenceZipCheck, error) {
	if err := ctx.Err(); err != nil {
		return evidenceZipCheck{}, err
	}
	result, err := inspectEvidenceZip(ctx, input, size)
	if cancelled := ctx.Err(); cancelled != nil {
		return evidenceZipCheck{}, cancelled
	}
	return result, err
}

func inspectEvidenceZip(ctx context.Context, input io.ReaderAt, size int64) (evidenceZipCheck, error) {
	archive, err := zip.NewReader(cancellableEvidenceReader{ctx: ctx, input: input}, size)
	if err != nil {
		return evidenceZipCheck{}, errEvidenceNotZip
	}
	if len(archive.File) > maxEvidenceZipEntries+1 {
		return evidenceZipCheck{}, errEvidenceZipLimit
	}
	files := make(map[string]*zip.File, len(archive.File))
	var declaredSize uint64
	for _, file := range archive.File {
		if !safeEvidenceName(file.Name) || !file.Mode().IsRegular() || files[file.Name] != nil {
			return evidenceZipCheck{}, errEvidenceZipEntry
		}
		if file.UncompressedSize64 > maxEvidenceZipExpanded-declaredSize {
			return evidenceZipCheck{}, errEvidenceZipLimit
		}
		declaredSize += file.UncompressedSize64
		files[file.Name] = file
	}
	manifest := files[evidenceManifestName]
	if manifest == nil {
		return evidenceZipCheck{}, errEvidenceManifestMissing
	}
	expected, err := readEvidenceManifest(manifest)
	if err != nil {
		return evidenceZipCheck{}, err
	}
	delete(files, evidenceManifestName)

	names := make([]string, 0, len(expected)+len(files))
	for name := range expected {
		names = append(names, name)
	}
	for name := range files {
		if _, listed := expected[name]; !listed {
			names = append(names, name)
		}
	}
	slices.Sort(names)

	result := evidenceZipCheck{Valid: true}
	remaining := int64(maxEvidenceZipExpanded)
	for _, name := range names {
		check := evidenceZipFileCheck{Name: name, Expected: expected[name]}
		switch {
		case files[name] == nil:
			check.Status = "Falta en el ZIP"
		case check.Expected == "":
			check.Status = "Sin huella en el manifiesto"
		default:
			actual, read, err := evidenceZipHash(ctx, files[name], remaining)
			remaining -= read
			switch {
			case remaining < 0:
				return evidenceZipCheck{}, errEvidenceZipLimit
			case err != nil:
				check.Status = "Archivo dañado"
			case actual != check.Expected:
				check.Actual, check.Status = actual, "Huella distinta"
			default:
				check.Actual, check.Status = actual, "Coincide"
			}
		}
		result.Valid = result.Valid && check.Status == "Coincide"
		result.Files = append(result.Files, check)
	}
	return result, nil
}

func readEvidenceManifest(file *zip.File) (map[string]string, error) {
	if file.UncompressedSize64 > maxEvidenceManifest {
		return nil, errEvidenceManifestInvalid
	}
	content, err := file.Open()
	if err != nil {
		return nil, errEvidenceManifestInvalid
	}
	defer content.Close()
	data, err := io.ReadAll(io.LimitReader(content, maxEvidenceManifest+1))
	if err != nil || len(data) > maxEvidenceManifest {
		return nil, errEvidenceManifestInvalid
	}
	expected := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		hash, name, found := strings.Cut(scanner.Text(), "  ")
		decoded, err := hex.DecodeString(hash)
		if !found || err != nil || len(decoded) != sha256.Size || name == evidenceManifestName ||
			!safeEvidenceName(name) || expected[name] != "" || len(expected) == maxEvidenceZipEntries {
			return nil, errEvidenceManifestInvalid
		}
		expected[name] = strings.ToLower(hash)
	}
	if scanner.Err() != nil || len(expected) == 0 {
		return nil, errEvidenceManifestInvalid
	}
	return expected, nil
}

func evidenceZipHash(ctx context.Context, file *zip.File, limit int64) (string, int64, error) {
	content, err := file.Open()
	if err != nil {
		return "", 0, err
	}
	defer content.Close()
	hash := sha256.New()
	read, err := io.Copy(hash, io.LimitReader(contextReader{ctx: ctx, input: content}, limit+1))
	return hex.EncodeToString(hash.Sum(nil)), read, err
}
