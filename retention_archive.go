package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const retentionArchiveFilename = "seleccion.db"

var (
	errEmptyRetentionArchive   = errors.New("El historial no tiene registros anteriores a esa fecha de corte.")
	errChangedRetentionArchive = errors.New("La selección cambió. Actualiza la vista previa para descargar la copia.")
)

func readRetentionArchiveKey(key string) (string, error) {
	if len(key) != sha256.Size*2 {
		return "", errors.New("Actualiza la vista previa para descargar la copia de los registros.")
	}
	if _, err := hex.DecodeString(key); err != nil {
		return "", errors.New("La selección de la vista previa no es válida. Actualiza la vista para descargar la copia.")
	}
	return strings.ToLower(key), nil
}

const archiveCandidateColumns = `id, name, retained_at, is_report, report_bytes, partial_bytes, diagnostic_bytes,
	xml_hash, html_hash, partial_hash, linked_report, run_state, run_diagnostic`

func summarizeRetentionCandidates(ctx context.Context, tx *sql.Tx, cutoff int64, excluded string) (retentionTotals, string, error) {
	query := retentionCandidates + "SELECT " + archiveCandidateColumns + " FROM candidates ORDER BY is_report, id"
	rows, err := tx.QueryContext(ctx, query, cutoff, excluded)
	if err != nil {
		return retentionTotals{}, "", err
	}
	return fingerprintArchiveCandidates(rows, cutoff)
}

func fingerprintArchiveCandidates(rows *sql.Rows, cutoff int64) (retentionTotals, string, error) {
	defer rows.Close()
	digest := sha256.New()
	encoder := json.NewEncoder(digest)
	var totals retentionTotals
	if err := encoder.Encode(cutoff); err != nil {
		return totals, "", err
	}
	var entry struct {
		ID, Name                                  string
		ReferenceAt, Report, Partial, Diagnostics int64
		IsReport                                  bool
		XMLHash, HTMLHash, PartialHash            string
		LinkedReport, State, Diagnostic           string
	}
	for rows.Next() {
		if err := rows.Scan(&entry.ID, &entry.Name, &entry.ReferenceAt, &entry.IsReport,
			&entry.Report, &entry.Partial, &entry.Diagnostics, &entry.XMLHash, &entry.HTMLHash, &entry.PartialHash,
			&entry.LinkedReport, &entry.State, &entry.Diagnostic); err != nil {
			return totals, "", err
		}
		if err := encoder.Encode(&entry); err != nil {
			return totals, "", err
		}
		if entry.IsReport {
			totals.Reports++
		} else {
			totals.Runs++
		}
		totals.ReportBytes += entry.Report
		totals.PartialBytes += entry.Partial
		totals.DiagnosticBytes += entry.Diagnostics
	}
	if err := rows.Err(); err != nil {
		return totals, "", err
	}
	if totals.Reports+totals.Runs == 0 {
		return totals, "", nil
	}
	return totals, hex.EncodeToString(digest.Sum(nil)), nil
}

func (store *historyStore) retentionArchive(ctx context.Context, directory string, selection retentionSelection, expectedKey string) (string, error) {
	return store.writeRetentionArchive(ctx, filepath.Join(directory, retentionArchiveFilename), selection, expectedKey)
}

func (store *historyStore) writeRetentionArchive(ctx context.Context, path string, selection retentionSelection, expectedKey string) (string, error) {
	archive, err := openHistoryDatabase(ctx, filepath.Dir(path), filepath.Base(path), "deferred")
	if err != nil {
		return "", err
	}
	defer archive.db.Close()
	conn, err := archive.db.Conn(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `ATTACH DATABASE ? AS archive_source`, historyDSN(store.path, "mode=ro")); err != nil {
		return "", err
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err := copyRetentionSelection(ctx, tx, selection, expectedKey); err != nil {
		return "", err
	}
	return archive.path, tx.Commit()
}

func copyRetentionSelection(ctx context.Context, tx *sql.Tx, choice retentionSelection, expectedKey string) error {
	// La selección y los registros proceden de la misma lectura SQLite del origen.
	if err := choice.checkExclusions(ctx, tx, "archive_source."); err != nil {
		return err
	}
	cutoff := choice.Cutoff.UnixMilli()
	selection := "CREATE TEMP TABLE archive_candidates AS " + retentionCandidatesSQL("archive_source.") +
		"SELECT " + archiveCandidateColumns + " FROM candidates"
	if _, err := tx.ExecContext(ctx, selection, cutoff, choice.exclusionsJSON()); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+archiveCandidateColumns+" FROM archive_candidates ORDER BY is_report, id")
	if err != nil {
		return err
	}
	_, key, err := fingerprintArchiveCandidates(rows, cutoff)
	if err != nil {
		return err
	}
	if key == "" {
		return errEmptyRetentionArchive
	}
	if key != expectedKey {
		return errChangedRetentionArchive
	}

	// Conserva el rowid para reproducir los desempates de fechas del historial.
	const reportColumns = `rowid, id, source, version, imported_at, hosts, open_ports,
		xml_sha256, original_xml, report_html, html_sha256, host_search, observed_at, greeting_services`
	const profileColumns = `rowid, id, name, ports, read_greeting, read_certificate, timeout_seconds, edit_revision, modified_at`
	const runBeforeReport = `rowid, id, target, ports, profile_name, state, message, started_at, finished_at`
	const runAfterReport = `partial_xml, exit_code, diagnostic, diagnostic_truncated,
		read_greeting, read_certificate, invocation, partial_xml_sha256`
	queries := []string{
		`INSERT INTO main.imports (` + reportColumns + `) SELECT ` + reportColumns + ` FROM archive_source.imports
			WHERE id IN (SELECT id FROM archive_candidates WHERE is_report = 1)`,
		`INSERT INTO main.report_host_terms (term, report_id)
			SELECT term, report_id FROM archive_source.report_host_terms
			WHERE report_id IN (SELECT id FROM archive_candidates WHERE is_report = 1)`,
		`INSERT INTO main.scan_runs (` + runBeforeReport + `, report_id, ` + runAfterReport + `)
			SELECT ` + runBeforeReport + `,
				CASE WHEN report_id IN (SELECT id FROM archive_candidates WHERE is_report = 1) THEN report_id END,
				` + runAfterReport + ` FROM archive_source.scan_runs
			WHERE id IN (SELECT id FROM archive_candidates WHERE is_report = 0)`,
		`DELETE FROM main.scan_profiles`,
		`INSERT INTO main.scan_profiles (` + profileColumns + `) SELECT ` + profileColumns + ` FROM archive_source.scan_profiles`,
		`UPDATE main.scan_settings SET (allowed_ips, retention_days) =
			(SELECT allowed_ips, retention_days FROM archive_source.scan_settings WHERE id = 1) WHERE id = 1`,
	}
	for _, query := range queries {
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	return nil
}

func (a *app) downloadRetentionArchive(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	query := r.URL.Query()
	selection, err := readRetentionSelection(query, time.Now())
	if err != nil {
		a.renderBackup(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	expectedKey, err := readRetentionArchiveKey(query.Get("seleccion"))
	if err != nil {
		a.renderBackup(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	extendBackupTransfer(w, false)
	if r.PostForm.Get("formato") == "guardar" {
		a.saveRetentionRecovery(w, r, selection, expectedKey)
		return
	}
	directory, err := os.MkdirTemp("", "cyberscanner-archivo-caducidad-")
	if err != nil {
		a.retentionArchiveError(w, r, err)
		return
	}
	defer removeRetentionArchiveDirectory(directory)
	file, err := a.history.retentionArchive(r.Context(), directory, selection, expectedKey)
	if err != nil {
		a.retentionArchiveError(w, r, err)
		return
	}
	if err := checkHistoryBackup(r.Context(), file, nil); err != nil {
		a.retentionArchiveError(w, r, err)
		return
	}
	sendHistoryBackup(w, r.Context(), file, "CyberScanner-seleccion-"+selection.Cutoff.Format(time.DateOnly)+".db", r.PostForm.Get("formato") == "zip")
}

func (a *app) saveRetentionRecovery(w http.ResponseWriter, r *http.Request, selection retentionSelection, key string) {
	if a.recovery == nil {
		a.renderBackup(w, r, http.StatusConflict, "Guarda la copia desde el historial principal.")
		return
	}
	id, err := a.recovery.saveRetentionSelection(r.Context(), a.history, selection, key)
	if err != nil {
		if errors.Is(err, errChangedRetentionArchive) || errors.Is(err, errEmptyRetentionArchive) || errors.Is(err, errRetentionUnknownExclusion) {
			a.retentionArchiveError(w, r, err)
		} else {
			a.recoveryResult(w, r, err)
		}
		return
	}
	query := selection.query()
	query.Set("seleccion", key)
	query.Set("copia", id)
	query.Set("copia_revisionada", a.retentionSavedProof(selection, key, id))
	http.Redirect(w, r, retentionRemovalPath+"?"+query.Encode()+"#copia-previa", http.StatusSeeOther)
}

func removeRetentionArchiveDirectory(directory string) {
	if err := removeBackupFile(filepath.Join(directory, retentionArchiveFilename)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("CyberScanner: retirar un archivo temporal de caducidad: %v", err)
	}
	if err := os.RemoveAll(directory); err != nil {
		log.Printf("CyberScanner: retirar la carpeta temporal de caducidad: %v", err)
	}
}

func (a *app) retentionArchiveError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errChangedRetentionArchive):
		a.renderBackup(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, errEmptyRetentionArchive), errors.Is(err, errRetentionUnknownExclusion):
		a.renderBackup(w, r, http.StatusUnprocessableEntity, err.Error())
	case historyStorageFull(err):
		log.Printf("CyberScanner: preparar la copia de registros de caducidad: %v", err)
		a.renderBackup(w, r, http.StatusInsufficientStorage, "No hay espacio suficiente en la carpeta temporal para preparar la copia de los registros.")
	default:
		serverError(w, err)
	}
}
