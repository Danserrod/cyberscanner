package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var errInvalidHistoryBackup = errors.New("La copia del historial no es válida.")

func restoreHistory(ctx context.Context, source, dir string) error {
	info, err := os.Stat(source)
	if err != nil {
		return fmt.Errorf("leer la copia del historial: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("selecciona un archivo de copia del historial")
	}
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("leer la copia del historial: %w", err)
	}
	defer input.Close()
	return restoreHistoryFromReader(ctx, input, dir)
}

func restoreHistoryFromReader(ctx context.Context, input io.Reader, dir string) error {
	if dir == "" {
		return errors.New("indica con -data-dir una carpeta nueva para la copia")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	// El directorio nuevo reserva el destino y evita reemplazar un historial existente.
	if err := os.Mkdir(dir, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("la carpeta indicada con -data-dir ya existe. Elige una carpeta nueva")
		}
		return fmt.Errorf("crear la carpeta de recuperación: %w", err)
	}
	pending := filepath.Join(dir, "copia.pendiente")
	defer os.Remove(dir)
	defer os.Remove(pending)

	output, err := os.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("crear la copia temporal: %w", err)
	}
	_, copyErr := io.Copy(output, input)
	if err := errors.Join(copyErr, output.Close()); err != nil {
		return fmt.Errorf("guardar la copia temporal: %w", err)
	}
	if err := validateHistoryBackup(ctx, pending); err != nil {
		return fmt.Errorf("%w %v", errInvalidHistoryBackup, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(pending, filepath.Join(dir, historyFilename)); err != nil {
		return fmt.Errorf("guardar la copia validada: %w", err)
	}
	return nil
}

func validateHistoryBackup(ctx context.Context, file string) error {
	db, err := sql.Open("sqlite", historyDSN(file, "mode=ro&immutable=1&_pragma=trusted_schema%280%29"))
	if err != nil {
		return err
	}
	defer db.Close()
	var schema int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
		return err
	}
	// La primera versión que permitía descargar copias ya usaba el esquema 6.
	if schema < 6 || schema > historySchemaVersion {
		return fmt.Errorf("versión de copia no compatible: %d", schema)
	}
	var validTables, unexpectedObjects int
	requiredTables := "'imports', 'scan_profiles', 'scan_runs'"
	tableCount := 3
	if schema >= 12 {
		requiredTables += ", 'scan_settings'"
		tableCount++
	}
	err = db.QueryRowContext(ctx, fmt.Sprintf(`SELECT count(*) FILTER (
		WHERE type = 'table' AND name IN (%s)
			AND upper(ltrim(sql)) LIKE 'CREATE TABLE %%'),
		count(*) FILTER (WHERE name NOT LIKE 'sqlite\_%%' ESCAPE '\'
			AND (type != 'table' OR name NOT IN (%s)))
		FROM sqlite_schema`, requiredTables, requiredTables)).Scan(&validTables, &unexpectedObjects)
	if err != nil {
		return err
	}
	if validTables != tableCount || unexpectedObjects != 0 {
		return errors.New("el archivo no contiene las tablas de una copia de CyberScanner")
	}
	observedColumn := ""
	if schema >= 7 {
		observedColumn = ", observed_at"
	}
	profileColumns := "id, name, ports"
	scanRunQuery := scanRunFields + " FROM scan_runs"
	if schema >= 8 {
		observedColumn += ", greeting_services"
		profileColumns += ", read_greeting"
		scanRunQuery = scanRunFields + ", read_greeting FROM scan_runs"
	}
	if schema >= 9 {
		profileColumns += ", read_certificate"
		scanRunQuery = scanRunOptions + " FROM scan_runs"
	}
	if schema >= 10 {
		scanRunQuery = scanRunInvocation + " FROM scan_runs"
	}
	if schema >= 13 {
		scanRunQuery = selectScanRun
	}
	if schema >= 11 {
		profileColumns += ", timeout_seconds"
	}
	if schema >= 14 {
		profileColumns += ", edit_revision, modified_at"
	}
	for _, query := range []string{
		"SELECT id, source, version, imported_at, hosts, open_ports, xml_sha256, original_xml, report_html, html_sha256, host_search" + observedColumn + " FROM imports LIMIT 0",
		"SELECT " + profileColumns + " FROM scan_profiles LIMIT 0",
		scanRunQuery + " LIMIT 0",
	} {
		rows, err := db.QueryContext(ctx, query)
		if err != nil {
			return fmt.Errorf("estructura de la copia no compatible: %w", err)
		}
		rows.Close()
	}
	if schema >= 12 {
		var allowed string
		if err := db.QueryRowContext(ctx, "SELECT allowed_ips FROM scan_settings WHERE id = 1").Scan(&allowed); err != nil {
			return fmt.Errorf("configuración de alcance de la copia no válida: %w", err)
		}
		policy, err := parseScanPolicy(allowed)
		if err != nil || string(policy) != allowed {
			return errors.New("la copia contiene una configuración de alcance no válida")
		}
	}
	var integrity string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&integrity); err != nil {
		return err
	}
	if integrity != "ok" {
		return errors.New("SQLite detectó daños en la copia")
	}
	rows, err := db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("la copia tiene referencias a registros que faltan")
	}
	return rows.Err()
}
