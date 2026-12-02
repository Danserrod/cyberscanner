package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"time"
)

const scanRunFields = `SELECT id, target, ports, profile_name, state, message, started_at, finished_at,
	coalesce(report_id, ''), partial_xml IS NOT NULL, exit_code, diagnostic, diagnostic_truncated`

const scanRunOptions = scanRunFields + `, read_greeting, read_certificate`
const scanRunInvocation = scanRunOptions + `, invocation`
const selectScanRun = scanRunInvocation + `, partial_xml_sha256,
	coalesce(octet_length(partial_xml), 0) + coalesce(octet_length(diagnostic), 0)
		+ coalesce((SELECT ` + historyEvidenceSize + ` FROM imports WHERE imports.id = scan_runs.report_id), 0)
	FROM scan_runs`
const selectPartialXML = `SELECT partial_xml, partial_xml_sha256 FROM scan_runs WHERE id = ?
	AND (partial_xml IS NOT NULL OR partial_xml_sha256 != '')`

var errScanStillActive = errors.New("La ejecución debe terminar antes de poder eliminarla.")

func (job scanJob) HasSessionEvidence() bool {
	return job.ResultNotSaved || len(job.SessionXML) != 0
}

func (job scanJob) ReportUnavailable() bool {
	return job.CanDelete() && job.State == "completado" && job.ReportID == ""
}

func (job scanJob) CanExportRunEvidence() bool {
	return job.CanDelete() && (job.State != "completado" || job.ReportID == "")
}

func (job scanJob) CanDelete() bool {
	return !job.Active() && !job.FinishedAt.IsZero() && !job.ResultNotSaved
}

func (job scanJob) EvidenceSize() string { return formatByteSize(job.EvidenceBytes) }

func (job scanJob) durationMillis() int64 {
	return max(0, job.FinishedAt.UnixMilli()-job.StartedAt.UnixMilli())
}

func (job scanJob) Duration() string {
	return (time.Duration(job.durationMillis()) * time.Millisecond).String()
}

func (store *historyStore) beginScan(ctx context.Context, job scanJob, policy scanPolicy) error {
	invocation, err := json.Marshal(job.Invocation)
	if err != nil {
		return err
	}
	var id string
	// La comparación y el registro de inicio forman una operación SQLite.
	err = store.db.QueryRowContext(ctx, `INSERT INTO scan_runs
		(id, target, ports, profile_name, state, started_at, read_greeting, read_certificate, invocation)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
		FROM scan_settings WHERE id = 1 AND allowed_ips = ? RETURNING id`,
		job.ID, job.Spec.Target.String(), job.Spec.Ports, job.Spec.ProfileName, job.State, job.StartedAt.UnixMilli(),
		job.Spec.ReadGreeting, job.Spec.ReadCertificate, string(invocation), string(policy)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return errScanPolicyReview
	}
	return err
}

func (store *historyStore) markInterruptedScans(ctx context.Context) error {
	_, err := store.db.ExecContext(ctx, `UPDATE scan_runs SET state = 'interrumpido',
		message = 'La aplicación se cerró antes de registrar el resultado.', finished_at = ?
		WHERE state = 'en curso'`, time.Now().UnixMilli())
	return err
}

func (store *historyStore) finishScan(ctx context.Context, job scanJob, data []byte) error {
	var changed string
	var partial any
	var hash string
	if len(data) != 0 {
		partial = data
		hash = sha256Hex(data)
	}
	return store.db.QueryRowContext(ctx, `UPDATE scan_runs SET state = ?, message = ?, finished_at = ?, partial_xml = ?, partial_xml_sha256 = ?,
		exit_code = ?, diagnostic = ?, diagnostic_truncated = ? WHERE id = ? AND state = 'en curso' RETURNING id`,
		job.State, job.Message, job.FinishedAt.UnixMilli(), partial, hash,
		job.Diagnostic.ExitCode, job.Diagnostic.Output, job.Diagnostic.Truncated, job.ID).Scan(&changed)
}

func (store *historyStore) saveCompletedScan(ctx context.Context, job scanJob, entry historyEntry, xmlHash string, original, report []byte) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := saveHistoryEntry(ctx, tx, entry, xmlHash, original, report); err != nil {
		return err
	}
	var changed string
	if err := tx.QueryRowContext(ctx, `UPDATE scan_runs SET state = ?, message = ?, finished_at = ?, report_id = ?,
		exit_code = ?, diagnostic = ?, diagnostic_truncated = ? WHERE id = ? AND state = 'en curso' RETURNING id`,
		job.State, job.Message, job.FinishedAt.UnixMilli(), entry.ID,
		job.Diagnostic.ExitCode, job.Diagnostic.Output, job.Diagnostic.Truncated, job.ID).Scan(&changed); err != nil {
		return err
	}
	return tx.Commit()
}

func readScanRun(row interface{ Scan(...any) error }) (scanJob, error) {
	var job scanJob
	var target string
	var invocation []byte
	var started int64
	var finished sql.NullInt64
	err := row.Scan(&job.ID, &target, &job.Spec.Ports, &job.Spec.ProfileName, &job.State, &job.Message,
		&started, &finished, &job.ReportID, &job.HasPartialXML,
		&job.Diagnostic.ExitCode, &job.Diagnostic.Output, &job.Diagnostic.Truncated, &job.Spec.ReadGreeting, &job.Spec.ReadCertificate, &invocation, &job.PartialXMLSHA256, &job.EvidenceBytes)
	if err != nil {
		return scanJob{}, err
	}
	if err := json.Unmarshal(invocation, &job.Invocation); err != nil {
		return scanJob{}, err
	}
	job.HasPartialXML = job.HasPartialXML || job.PartialXMLSHA256 != ""
	job.Spec.Target, err = netip.ParseAddr(target)
	job.StartedAt = time.UnixMilli(started)
	if finished.Valid {
		job.FinishedAt = time.UnixMilli(finished.Int64)
	}
	return job, err
}

func (store *historyStore) scanRun(ctx context.Context, id string) (scanJob, error) {
	return readScanRun(store.db.QueryRowContext(ctx, selectScanRun+` WHERE id = ?`, id))
}

func (store *historyStore) partialScanXML(ctx context.Context, id string) ([]byte, error) {
	return readStoredArtifact(store.db.QueryRowContext(ctx, selectPartialXML, id), false)
}

func (store *historyStore) deleteScanRun(ctx context.Context, id string) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	job, err := readScanRun(tx.QueryRowContext(ctx, selectScanRun+` WHERE id = ?`, id))
	if err != nil {
		return err
	}
	if !job.CanDelete() {
		return errScanStillActive
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM scan_runs WHERE id = ?`, id); err != nil {
		return err
	}
	if job.ReportID != "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM imports WHERE id = ?`, job.ReportID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
