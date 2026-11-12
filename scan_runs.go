package main

import (
	"context"
	"database/sql"
	"net/netip"
	"time"
)

const selectScanRun = `SELECT id, target, ports, profile_name, state, message, started_at, finished_at,
	coalesce(report_id, ''), partial_xml IS NOT NULL FROM scan_runs`

func (store *historyStore) beginScan(ctx context.Context, job scanJob) error {
	_, err := store.db.ExecContext(ctx, `INSERT INTO scan_runs
		(id, target, ports, profile_name, state, started_at) VALUES (?, ?, ?, ?, ?, ?)`,
		job.ID, job.Spec.Target.String(), job.Spec.Ports, job.Spec.ProfileName, job.State, job.StartedAt.UnixMilli())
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
	if len(data) != 0 {
		partial = data
	}
	return store.db.QueryRowContext(ctx, `UPDATE scan_runs SET state = ?, message = ?, finished_at = ?, partial_xml = ?
		WHERE id = ? AND state = 'en curso' RETURNING id`,
		job.State, job.Message, job.FinishedAt.UnixMilli(), partial, job.ID).Scan(&changed)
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
	if err := tx.QueryRowContext(ctx, `UPDATE scan_runs SET state = ?, message = ?, finished_at = ?, report_id = ?
		WHERE id = ? AND state = 'en curso' RETURNING id`,
		job.State, job.Message, job.FinishedAt.UnixMilli(), entry.ID, job.ID).Scan(&changed); err != nil {
		return err
	}
	return tx.Commit()
}

func readScanRun(row interface{ Scan(...any) error }) (scanJob, error) {
	var job scanJob
	var target string
	var started int64
	var finished sql.NullInt64
	err := row.Scan(&job.ID, &target, &job.Spec.Ports, &job.Spec.ProfileName, &job.State, &job.Message,
		&started, &finished, &job.ReportID, &job.HasPartialXML)
	if err != nil {
		return scanJob{}, err
	}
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

func (store *historyStore) scanRuns(ctx context.Context) ([]scanJob, error) {
	rows, err := store.db.QueryContext(ctx, selectScanRun+` ORDER BY started_at DESC, rowid DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var jobs []scanJob
	for rows.Next() {
		job, err := readScanRun(rows)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	return jobs, rows.Err()
}

func (store *historyStore) partialScanXML(ctx context.Context, id string) ([]byte, error) {
	var data []byte
	err := store.db.QueryRowContext(ctx, `SELECT partial_xml FROM scan_runs WHERE id = ? AND partial_xml IS NOT NULL`, id).Scan(&data)
	return data, err
}
