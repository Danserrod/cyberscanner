package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
)

type evidenceCLIOptions struct {
	ExportID, RunID, OutputPath, VerifyPath string
	IncludeDiagnostic                       bool
}

func (options evidenceCLIOptions) requested() bool {
	return options.exports() || options.OutputPath != "" || options.VerifyPath != "" || options.IncludeDiagnostic
}

func (options evidenceCLIOptions) exports() bool {
	return options.ExportID != "" || options.RunID != ""
}

func (options evidenceCLIOptions) write(ctx context.Context, output io.Writer, directory string) (bool, error) {
	if options.VerifyPath != "" {
		if options.exports() || options.OutputPath != "" || options.IncludeDiagnostic {
			return false, errors.New("Usa -verify-evidence y la exportación en comandos separados.")
		}
		return verifyEvidenceFile(ctx, output, options.VerifyPath)
	}
	if !options.exports() {
		return false, errors.New("Indica el informe con -export-evidence o la ejecución con -export-run-evidence.")
	}
	if options.RunID != "" && (options.ExportID != "" || options.IncludeDiagnostic) {
		return false, errors.New("Usa -export-run-evidence por separado. El ZIP incluye el diagnóstico disponible.")
	}

	history, err := openHistoryReadOnly(ctx, directory)
	if err != nil {
		return false, err
	}
	defer history.db.Close()
	archive, err := options.archive(ctx, history)
	if err != nil {
		return false, err
	}
	err = writeCLIExport(output, options.OutputPath, archive)
	return err == nil, err
}

func (options evidenceCLIOptions) archive(ctx context.Context, history *historyStore) ([]byte, error) {
	if options.RunID != "" {
		evidence, err := history.scanRunEvidence(ctx, options.RunID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("La ejecución elegida ya no está disponible en el historial.")
		}
		if err != nil {
			return nil, err
		}
		return createScanRunZip(evidence)
	}
	evidence, err := history.evidence(ctx, options.ExportID, true)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("El informe elegido ya no está disponible en el historial.")
	}
	if err != nil {
		return nil, err
	}
	if err := evidence.verification().problem(); err != nil {
		return nil, err
	}
	return createEvidenceZip(evidence, options.IncludeDiagnostic)
}

func writeCLIExport(output io.Writer, path string, data []byte) error {
	if path == "" {
		_, err := output.Write(data)
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		_ = removeBackupFile(path)
		return err
	}
	return nil
}

func verifyEvidenceFile(ctx context.Context, output io.Writer, path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("Selecciona un archivo ZIP de evidencias.")
	}
	if info.Size() > maxEvidenceZipUpload {
		return false, errors.New("El ZIP supera el límite de 20 MiB.")
	}
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	result, err := checkEvidenceZip(ctx, file, info.Size())
	if err != nil {
		return false, err
	}
	document := struct {
		SchemaVersion int `json:"schema_version"`
		evidenceZipCheck
	}{SchemaVersion: 1, evidenceZipCheck: result}
	return result.Valid, json.NewEncoder(output).Encode(document)
}
