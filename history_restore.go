package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const recoveryStorageFullMessage = "No hay espacio suficiente en el volumen de recuperación para guardar la copia."

var (
	errInvalidHistoryBackup = errors.New("La copia del historial no es válida.")
	errInvalidBackupHash    = errors.New("Introduce una huella SHA-256 de 64 caracteres hexadecimales.")
	errBackupHashMismatch   = errors.New("La huella SHA-256 de la copia no coincide con la indicada.")
)

type backupVerification struct {
	HistorySchema    int                  `json:"history_schema_version"`
	Reports          int                  `json:"reports"`
	Runs             int                  `json:"scan_runs"`
	Profiles         int                  `json:"profiles"`
	Bytes            int64                `json:"bytes"`
	SHA256           string               `json:"sha256"`
	Evidence         *backupEvidenceCheck `json:"evidence,omitempty"`
	HostIndex        *hostIndexAudit      `json:"host_index,omitempty"`
	IndexUnavailable bool                 `json:"index_unavailable,omitempty"`
}

func (result backupVerification) Size() string { return formatByteSize(result.Bytes) }

func (result backupVerification) HasIssues() bool {
	return result.Evidence.HasIssues() || (result.HostIndex != nil && result.HostIndex.HasIssues())
}

func parseBackupHash(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if len(value) != hex.EncodedLen(sha256.Size) {
		return "", errInvalidBackupHash
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", errInvalidBackupHash
	}
	return strings.ToLower(value), nil
}

func checkBackupHash(digest, expected string) error {
	if expected != "" && digest != expected {
		return errBackupHashMismatch
	}
	return nil
}

type backupIndexMode uint8

const (
	backupIndexNone backupIndexMode = iota
	backupIndexMetadata
	backupIndexFromXML
)

type restoreOptions struct {
	expectedHash  string
	checkEvidence bool
	indexMode     backupIndexMode
	issueLimit    int
	originName    string
}

type restoreVerificationError struct {
	verification backupVerification
}

func (err *restoreVerificationError) Error() string {
	if err.verification.HostIndex == nil || !err.verification.HostIndex.HasIssues() {
		return "La recuperación se detuvo al detectar evidencias ausentes o modificadas."
	}
	if err.verification.HostIndex.XML != nil {
		return "La recuperación se detuvo por discrepancias al cotejar el índice de equipos con los XML originales."
	}
	if err.verification.Evidence.HasIssues() {
		return "La recuperación se detuvo al detectar diferencias en el índice de equipos y evidencias ausentes o modificadas."
	}
	return "La recuperación se detuvo al detectar diferencias en el índice de equipos."
}

type contextReader struct {
	ctx   context.Context
	input io.Reader
}

func (reader contextReader) Read(data []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.input.Read(data)
}

func restoreHistory(ctx context.Context, source, dir string, options restoreOptions) error {
	archive, err := openHistoryBackupZip(source, options.expectedHash)
	if err != nil {
		return err
	}
	if archive != nil {
		defer archive.Close()
		options.expectedHash = archive.digest
		_, err := restoreHistoryFromReader(ctx, archive.database, dir, options)
		return err
	}
	resolved, err := resolveHistoryBackupInput(source, options.expectedHash)
	if err != nil {
		return err
	}
	options.expectedHash = resolved.expectedHash
	file, err := resolved.open()
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = restoreHistoryFromReader(ctx, backupFileReader{input: resolved, file: file}, dir, options)
	return err
}

func restoreHistoryFromReader(ctx context.Context, input io.Reader, dir string, options restoreOptions) (string, error) {
	return stageHistoryRestore(ctx, dir, options, func(output *os.File) (string, error) {
		digest, err := copyHistoryBackup(ctx, output, input)
		if err != nil {
			return "", fmt.Errorf("guardar la copia temporal: %w", err)
		}
		return digest, nil
	})
}

func stageHistoryRestore(ctx context.Context, dir string, options restoreOptions, prepare func(*os.File) (string, error)) (string, error) {
	if dir == "" {
		return "", errors.New("indica con -data-dir una carpeta nueva para la copia")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	// El directorio nuevo reserva el destino y evita reemplazar un historial existente.
	if err := os.Mkdir(dir, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", errors.New("la carpeta indicada con -data-dir ya existe. Elige una carpeta nueva")
		}
		return "", fmt.Errorf("crear la carpeta de recuperación: %w", err)
	}
	pending := filepath.Join(dir, "copia.pendiente")
	originFile := filepath.Join(dir, recoveryOriginFile)
	pendingCreated := false
	originSaved := false
	restored := false
	defer func() {
		if pendingCreated {
			if err := removeBackupFile(pending); err != nil && !errors.Is(err, os.ErrNotExist) {
				log.Printf("CyberScanner: retirar la copia de recuperación temporal: %v", err)
			}
		}
		if restored {
			return
		}
		if originSaved {
			if err := removeBackupFile(originFile); err != nil && !errors.Is(err, os.ErrNotExist) {
				log.Printf("CyberScanner: retirar el origen de una copia sin completar: %v", err)
			}
		}
		if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("CyberScanner: retirar la carpeta de recuperación sin completar: %v", err)
		}
	}()

	output, err := os.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("crear la copia temporal: %w", err)
	}
	pendingCreated = true
	defer output.Close()
	digest, err := prepare(output)
	if err != nil {
		return "", err
	}
	if err := checkBackupHash(digest, options.expectedHash); err != nil {
		return "", err
	}
	if options.checkEvidence || options.indexMode != backupIndexNone {
		verification, err := verifyPreparedHistory(ctx, pending, digest, backupVerificationOptions{
			checkEvidence: options.checkEvidence, indexMode: options.indexMode, issueLimit: options.issueLimit,
		})
		if err != nil {
			return "", err
		}
		if verification.HasIssues() {
			return "", &restoreVerificationError{verification: verification}
		}
	} else if err := checkHistoryBackup(ctx, pending, nil); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := syncBackupFile(pending); err != nil {
		return "", fmt.Errorf("sincronizar la copia recuperada: %w", err)
	}
	if options.originName != "" {
		origin := recoveryOrigin{SchemaVersion: 1, Name: options.originName, SHA256: digest}
		if err := saveRecoveryOrigin(dir, origin); err != nil {
			return "", fmt.Errorf("guardar el origen de la copia recuperada: %w", err)
		}
		originSaved = true
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// La copia aparece en la lista cuando historial.db y el origen ya están preparados.
	if err := installNewBackupFile(pending, filepath.Join(dir, historyFilename)); err != nil {
		return "", fmt.Errorf("guardar la copia validada: %w", err)
	}
	restored = true
	return digest, nil
}

type backupVerificationOptions struct {
	expectedHash, temporaryDir string
	checkEvidence              bool
	indexMode                  backupIndexMode
	issueLimit                 int
}

func verifyHistoryBackupFromReader(ctx context.Context, input io.Reader, options backupVerificationOptions) (backupVerification, error) {
	if err := ctx.Err(); err != nil {
		return backupVerification{}, err
	}
	pending, err := os.CreateTemp(options.temporaryDir, "cyberscanner-verificar-copia-*.db")
	if err != nil {
		return backupVerification{}, fmt.Errorf("preparar el archivo temporal de verificación: %w", err)
	}
	defer func() {
		if err := removeBackupFile(pending.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("CyberScanner: retirar la copia de verificación temporal: %v", err)
		}
	}()
	digest, err := copyHistoryBackup(ctx, pending, input)
	if err != nil {
		return backupVerification{}, err
	}
	if err := checkBackupHash(digest, options.expectedHash); err != nil {
		return backupVerification{}, err
	}
	path, err := filepath.Abs(pending.Name())
	if err != nil {
		return backupVerification{}, fmt.Errorf("resolver el archivo temporal de verificación: %w", err)
	}
	return verifyPreparedHistory(ctx, path, digest, options)
}

func verifyPreparedHistory(ctx context.Context, file, digest string, options backupVerificationOptions) (backupVerification, error) {
	info, err := os.Stat(file)
	if err != nil {
		return backupVerification{}, err
	}
	details := backupVerification{Bytes: info.Size(), SHA256: digest}
	if err := inspectBackupContents(ctx, file, &details, options); err != nil {
		return backupVerification{}, err
	}
	return details, nil
}

// Los SQLite sueltos se comprueban directamente, sin preparar un archivo temporal.
func verifyHistoryBackupFile(ctx context.Context, source, expectedHash string, checkEvidence bool) (backupVerification, error) {
	return verifyHistoryBackupWithOptions(ctx, source, backupVerificationOptions{expectedHash: expectedHash, checkEvidence: checkEvidence})
}

func verifyHistoryBackupWithOptions(ctx context.Context, source string, options backupVerificationOptions) (backupVerification, error) {
	archive, err := openHistoryBackupZip(source, options.expectedHash)
	if err != nil {
		return backupVerification{}, err
	}
	if archive != nil {
		defer archive.Close()
		options.expectedHash = archive.digest
		return verifyHistoryBackupFromReader(ctx, archive.database, options)
	}
	resolved, err := resolveHistoryBackupInput(source, options.expectedHash)
	if err != nil {
		return backupVerification{}, err
	}
	file, err := resolved.open()
	if err != nil {
		return backupVerification{}, err
	}
	defer file.Close()

	reader := backupFileReader{input: resolved, file: file}
	digest, err := hashHistoryBackup(ctx, reader)
	if err != nil {
		return backupVerification{}, fmt.Errorf("calcular el SHA-256 de la copia: %w", err)
	}
	if err := checkBackupHash(digest, resolved.expectedHash); err != nil {
		return backupVerification{}, err
	}
	details := backupVerification{Bytes: resolved.info.Size(), SHA256: digest}
	if err := inspectBackupContents(ctx, resolved.path, &details, options); err != nil {
		return backupVerification{}, err
	}
	if err := resolved.confirmUnchanged(); err != nil {
		return backupVerification{}, err
	}
	if err := ctx.Err(); err != nil {
		return backupVerification{}, err
	}
	return details, nil
}

func inspectBackupContents(ctx context.Context, file string, details *backupVerification, options backupVerificationOptions) error {
	if err := checkHistoryBackup(ctx, file, details); err != nil {
		return err
	}
	if options.checkEvidence {
		audit, err := inspectBackupEvidence(ctx, file, details.HistorySchema, options.issueLimit)
		if err != nil {
			return fmt.Errorf("comprobar las huellas de las evidencias: %w", err)
		}
		details.Evidence = audit
	}
	details.IndexUnavailable = options.indexMode != backupIndexNone && details.HistorySchema < 18
	if options.indexMode != backupIndexNone && !details.IndexUnavailable {
		db, err := sql.Open("sqlite", historyBackupDSN(file))
		if err != nil {
			return err
		}
		defer db.Close()
		store := historyStore{db: db}
		index, err := store.auditHostIndex(ctx, options.issueLimit, options.indexMode == backupIndexFromXML)
		if err != nil {
			return fmt.Errorf("comprobar el índice de equipos de la copia: %w", err)
		}
		details.HostIndex = &index
	}
	return ctx.Err()
}

func copyHistoryBackup(ctx context.Context, destination *os.File, input io.Reader) (string, error) {
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(destination, hash), contextReader{ctx: ctx, input: input})
	if err := errors.Join(copyErr, destination.Close()); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func hashHistoryBackup(ctx context.Context, input io.Reader) (string, error) {
	hash := sha256.New()
	if _, err := io.Copy(hash, contextReader{ctx: ctx, input: input}); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func checkHistoryBackup(ctx context.Context, file string, details *backupVerification) error {
	if err := inspectHistoryBackup(ctx, file, details); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w %v", errInvalidHistoryBackup, err)
	}
	return ctx.Err()
}

func validateHistoryBackup(ctx context.Context, file string) error {
	// Un historial ya recuperado puede tener cambios confirmados en WAL.
	return inspectHistoryDatabase(ctx, historyReadOnlyDSN(file), nil)
}

func historyBackupDSN(file string) string {
	return historyDSN(file, "mode=ro&immutable=1&_pragma=trusted_schema%280%29")
}

func inspectHistoryBackup(ctx context.Context, file string, details *backupVerification) error {
	return inspectHistoryDatabase(ctx, historyBackupDSN(file), details)
}

func inspectHistoryDatabase(ctx context.Context, dsn string, details *backupVerification) error {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var schema int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
		return err
	}
	// La primera versión que permitía descargar copias ya usaba el esquema 6.
	if schema < 6 || schema > historySchemaVersion {
		return fmt.Errorf("versión de copia no compatible: %d", schema)
	}
	if err := validateHistoryObjects(ctx, tx, schema); err != nil {
		return err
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
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return fmt.Errorf("estructura de la copia no compatible: %w", err)
		}
		rows.Close()
	}
	if schema >= 12 {
		var allowed string
		if err := tx.QueryRowContext(ctx, "SELECT allowed_ips FROM scan_settings WHERE id = 1").Scan(&allowed); err != nil {
			return fmt.Errorf("configuración de alcance de la copia no válida: %w", err)
		}
		policy, err := parseScanPolicy(allowed)
		if err != nil || string(policy) != allowed {
			return errors.New("la copia contiene una configuración de alcance no válida")
		}
	}
	if schema >= 16 {
		var days int
		var kind string
		if err := tx.QueryRowContext(ctx, "SELECT retention_days, typeof(retention_days) FROM scan_settings WHERE id = 1").Scan(&days, &kind); err != nil || kind != "integer" || days < 1 || days > maxRetentionDays {
			return errors.New("la copia contiene un plazo de caducidad no válido")
		}
	}
	if err := checkHistoryDates(ctx, tx, schema); err != nil {
		return err
	}
	var integrity string
	if err := tx.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&integrity); err != nil {
		return err
	}
	if integrity != "ok" {
		return errors.New("SQLite detectó daños en la copia")
	}
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("la copia tiene referencias a registros que faltan")
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if details != nil {
		details.HistorySchema = schema
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM imports), (SELECT count(*) FROM scan_runs),
			(SELECT count(*) FROM scan_profiles)`).Scan(&details.Reports, &details.Runs, &details.Profiles); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func checkHistoryDates(ctx context.Context, tx *sql.Tx, schema int) error {
	// El historial usa milisegundos UTC y los informes los exportan como RFC 3339.
	earliest := time.Date(0, time.January, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	latest := time.Date(9999, time.December, 31, 23, 59, 59, 999_000_000, time.UTC).UnixMilli()
	invalidDate := func(column string, nullable bool) string {
		types := "('integer')"
		if nullable {
			types = "('integer', 'null')"
		}
		return "(typeof(" + column + ") NOT IN " + types + " OR " + column + " NOT BETWEEN ?1 AND ?2)"
	}
	reportDates := invalidDate("imported_at", false)
	if schema >= 7 {
		reportDates += " OR " + invalidDate("observed_at", true)
	}
	runDates := invalidDate("started_at", false) + " OR " + invalidDate("finished_at", true)
	query := "SELECT EXISTS(SELECT 1 FROM imports WHERE " + reportDates + ")" +
		" OR EXISTS(SELECT 1 FROM scan_runs WHERE " + runDates + ")"
	if schema >= 14 {
		query += " OR EXISTS(SELECT 1 FROM scan_profiles WHERE " + invalidDate("modified_at", true) + ")"
	}
	if schema >= 17 {
		query += " OR EXISTS(SELECT 1 FROM retention_holds WHERE " + invalidDate("protected_at", false) + ")"
	}
	var unreadable bool
	if err := tx.QueryRowContext(ctx, query, earliest, latest).Scan(&unreadable); err != nil {
		return err
	}
	if unreadable {
		return errors.New("Se encontraron fechas ilegibles en el historial.")
	}
	return nil
}
