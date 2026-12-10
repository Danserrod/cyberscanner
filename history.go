package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const dateLayout = "02/01/2006 · 15:04:05 UTC"
const historySchemaVersion = 19
const historyFilename = "historial.db"

type historyStore struct {
	db   *sql.DB
	path string
}

type historyEntry struct {
	ID, Source, Version string
	ImportedAt          time.Time
	ObservedAt          time.Time
	Hosts, OpenPorts    int
	EvidenceBytes       int64
	HostSearch          string
	observationData     []byte
}

func (entry historyEntry) Date() string {
	return entry.ImportedAt.UTC().Format(dateLayout)
}

func (entry historyEntry) Size() string {
	return formatByteSize(entry.EvidenceBytes)
}

func formatByteSize(n int64) string {
	size := float64(n)
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	unit := 0
	for size >= 1024 && unit < len(units)-1 {
		size /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %s", size, units[unit])
}

func openHistory(ctx context.Context, dir string) (*historyStore, error) {
	return openHistoryDatabase(ctx, dir, historyFilename, "immediate")
}

func openHistoryDatabase(ctx context.Context, dir, name, transactionLock string) (*historyStore, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("crear la carpeta del historial: %w", err)
	}
	path := filepath.Join(dir, name)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("abrir el archivo del historial: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", historyDSN(path, "_pragma=busy_timeout%285000%29&_pragma=foreign_keys%281%29&_pragma=trusted_schema%280%29&_txlock="+transactionLock))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := migrateHistory(ctx, db); err != nil {
		db.Close()
		return nil, fmt.Errorf("preparar el historial SQLite: %w", err)
	}
	return &historyStore{db: db, path: path}, nil
}

func openHistoryReadOnly(ctx context.Context, directory string) (*historyStore, error) {
	file, err := filepath.Abs(filepath.Join(directory, historyFilename))
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", historyReadOnlyDSN(file))
	if err != nil {
		return nil, err
	}
	var schema int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("abrir el historial para consulta: %w", err)
	}
	if schema != historySchemaVersion {
		db.Close()
		return nil, errors.New("Abre el historial con esta versión de CyberScanner para actualizarlo antes de consultarlo.")
	}
	return &historyStore{db: db, path: file}, nil
}

func historyReadOnlyDSN(file string) string {
	return historyDSN(file, "mode=ro&_pragma=busy_timeout%285000%29&_pragma=trusted_schema%280%29")
}

func historyMaintenanceDSN(file string) string {
	return historyDSN(file, "mode=rw&_pragma=busy_timeout%285000%29&_pragma=foreign_keys%281%29&_pragma=trusted_schema%280%29&_txlock=immediate")
}

func openHistoryForMaintenance(ctx context.Context, directory string) (*historyStore, error) {
	path, err := filepath.Abs(filepath.Join(directory, historyFilename))
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", historyMaintenanceDSN(path))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var schema int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("abrir el historial para mantenimiento: %w", err)
	}
	if schema != historySchemaVersion {
		db.Close()
		return nil, errors.New("Abre el historial con esta versión de CyberScanner para actualizarlo antes de realizar el mantenimiento.")
	}
	return &historyStore{db: db, path: path}, nil
}

func historyDSN(path, query string) string {
	dbPath := filepath.ToSlash(path)
	if !strings.HasPrefix(dbPath, "/") {
		dbPath = "/" + dbPath
	}
	dsn := url.URL{Scheme: "file", Path: dbPath, RawQuery: query}
	return dsn.String()
}

func migrateHistory(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	switch version {
	case 0:
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS imports (
			id TEXT PRIMARY KEY,
			source TEXT NOT NULL,
			version TEXT NOT NULL,
			imported_at INTEGER NOT NULL,
			hosts INTEGER NOT NULL,
			open_ports INTEGER NOT NULL,
			xml_sha256 TEXT NOT NULL,
			original_xml BLOB NOT NULL,
			report_html BLOB NOT NULL
		)`); err != nil {
			return err
		}
		fallthrough
	case 1:
		if _, err := tx.ExecContext(ctx, `CREATE TABLE scan_profiles (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL COLLATE NOCASE UNIQUE,
			ports TEXT NOT NULL
		)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO scan_profiles (id, name, ports) VALUES
			('web', 'Web', '80,443'),
			('acceso-remoto', 'Acceso remoto', '22,3389')`); err != nil {
			return err
		}
		fallthrough
	case 2:
		if _, err := tx.ExecContext(ctx, `CREATE TABLE scan_runs (
			id TEXT PRIMARY KEY,
			target TEXT NOT NULL,
			ports TEXT NOT NULL,
			profile_name TEXT NOT NULL,
			state TEXT NOT NULL,
			message TEXT NOT NULL DEFAULT '',
			started_at INTEGER NOT NULL,
			finished_at INTEGER,
			report_id TEXT REFERENCES imports(id) ON DELETE SET NULL,
			partial_xml BLOB
		)`); err != nil {
			return err
		}
		fallthrough
	case 3:
		if _, err := tx.ExecContext(ctx, `ALTER TABLE imports ADD COLUMN html_sha256 TEXT`); err != nil {
			return err
		}
		fallthrough
	case 4:
		if err := migrateHistoryHostSearch(ctx, tx); err != nil {
			return err
		}
		fallthrough
	case 5:
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scan_runs ADD COLUMN exit_code INTEGER;
			ALTER TABLE scan_runs ADD COLUMN diagnostic TEXT NOT NULL DEFAULT '';
			ALTER TABLE scan_runs ADD COLUMN diagnostic_truncated INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
		fallthrough
	case 6:
		if err := migrateObservedDates(ctx, tx); err != nil {
			return err
		}
		fallthrough
	case 7:
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scan_profiles ADD COLUMN read_greeting INTEGER NOT NULL DEFAULT 0 CHECK (read_greeting IN (0, 1));
			ALTER TABLE scan_runs ADD COLUMN read_greeting INTEGER NOT NULL DEFAULT 0 CHECK (read_greeting IN (0, 1));
			ALTER TABLE imports ADD COLUMN greeting_services BLOB`); err != nil {
			return err
		}
		fallthrough
	case 8:
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scan_profiles ADD COLUMN read_certificate INTEGER NOT NULL DEFAULT 0 CHECK (read_certificate IN (0, 1));
			ALTER TABLE scan_runs ADD COLUMN read_certificate INTEGER NOT NULL DEFAULT 0 CHECK (read_certificate IN (0, 1))`); err != nil {
			return err
		}
		fallthrough
	case 9:
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scan_runs ADD COLUMN invocation TEXT NOT NULL DEFAULT 'null'`); err != nil {
			return err
		}
		fallthrough
	case 10:
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scan_profiles ADD COLUMN timeout_seconds INTEGER NOT NULL DEFAULT 0
			CHECK (timeout_seconds = 0 OR timeout_seconds BETWEEN 5 AND 60)`); err != nil {
			return err
		}
		fallthrough
	case 11:
		if _, err := tx.ExecContext(ctx, `CREATE TABLE scan_settings (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			allowed_ips TEXT NOT NULL
		); INSERT INTO scan_settings (id, allowed_ips) VALUES (1, '')`); err != nil {
			return err
		}
		fallthrough
	case 12:
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scan_runs ADD COLUMN partial_xml_sha256 TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
		fallthrough
	case 13:
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scan_profiles ADD COLUMN edit_revision INTEGER NOT NULL DEFAULT 1 CHECK (edit_revision >= 1);
			ALTER TABLE scan_profiles ADD COLUMN modified_at INTEGER`); err != nil {
			return err
		}
		fallthrough
	case 14:
		for _, index := range historyIndexes {
			if _, err := tx.ExecContext(ctx, index.createSQL()); err != nil {
				return err
			}
		}
		fallthrough
	case 15:
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE scan_settings ADD COLUMN retention_days INTEGER NOT NULL
			DEFAULT %d CHECK (typeof(retention_days) = 'integer' AND retention_days BETWEEN 1 AND %d)`,
			defaultRetentionDays, maxRetentionDays)); err != nil {
			return err
		}
		fallthrough
	case 16:
		if _, err := tx.ExecContext(ctx, createRetentionHoldsSQL); err != nil {
			return err
		}
		fallthrough
	case 17:
		if err := migrateReportHostTerms(ctx, tx); err != nil {
			return err
		}
		fallthrough
	case 18:
		if err := migrateRetentionHoldReasons(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", historySchemaVersion)); err != nil {
			return err
		}
	case historySchemaVersion:
	default:
		return fmt.Errorf("versión de historial no compatible: %d", version)
	}
	return tx.Commit()
}

func (store *historyStore) save(ctx context.Context, entry historyEntry, xmlHash string, original, report []byte) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := saveHistoryEntry(ctx, tx, entry, xmlHash, original, report); err != nil {
		return err
	}
	return tx.Commit()
}

func saveHistoryEntry(ctx context.Context, tx *sql.Tx, entry historyEntry, xmlHash string, original, report []byte) error {
	var observedAt any
	if !entry.ObservedAt.IsZero() {
		observedAt = entry.ObservedAt.UnixMilli()
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO imports
		(id, source, version, imported_at, hosts, open_ports, xml_sha256, original_xml, report_html, html_sha256, host_search, observed_at, greeting_services)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID, entry.Source, entry.Version, entry.ImportedAt.UnixMilli(), entry.Hosts, entry.OpenPorts,
		xmlHash, original, report, sha256Hex(report), entry.HostSearch, observedAt, entry.observationData)
	if err != nil {
		return err
	}
	return saveReportHostTerms(ctx, tx, entry.ID, entry.HostSearch)
}

const historyEvidenceSize = "length(original_xml) + length(report_html)"
const historyOrder = " ORDER BY imported_at DESC, rowid DESC"
const selectHistoryEntry = `SELECT id, source, version, imported_at, hosts, open_ports,
	` + historyEvidenceSize + `, host_search FROM imports`

func readHistoryEntry(row interface{ Scan(...any) error }) (historyEntry, error) {
	var entry historyEntry
	var importedAt int64
	err := row.Scan(&entry.ID, &entry.Source, &entry.Version, &importedAt, &entry.Hosts, &entry.OpenPorts, &entry.EvidenceBytes, &entry.HostSearch)
	entry.ImportedAt = time.UnixMilli(importedAt)
	return entry, err
}

func readHistoryEntries(rows *sql.Rows) ([]historyEntry, error) {
	defer rows.Close()
	var entries []historyEntry
	for rows.Next() {
		entry, err := readHistoryEntry(rows)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func (store *historyStore) entry(ctx context.Context, id string) (historyEntry, error) {
	return readHistoryEntry(store.db.QueryRowContext(ctx, selectHistoryEntry+` WHERE id = ?`, id))
}

func (store *historyStore) deleteReport(ctx context.Context, id string) error {
	var removed string
	return store.db.QueryRowContext(ctx, `DELETE FROM imports WHERE id = ? RETURNING id`, id).Scan(&removed)
}

func (store *historyStore) report(ctx context.Context, id string) ([]byte, error) {
	return readStoredArtifact(store.db.QueryRowContext(ctx, `SELECT report_html, coalesce(html_sha256, '') FROM imports WHERE id = ?`, id), false)
}

func (store *historyStore) original(ctx context.Context, id string) ([]byte, error) {
	return readStoredArtifact(store.db.QueryRowContext(ctx, `SELECT original_xml, xml_sha256 FROM imports WHERE id = ?`, id), true)
}

func readStoredArtifact(row *sql.Row, requireSaved bool) ([]byte, error) {
	var data []byte
	var saved string
	if err := row.Scan(&data, &saved); err != nil {
		return nil, err
	}
	if err := artifactFingerprint(data, saved).check(requireSaved); err != nil {
		return nil, err
	}
	return data, nil
}
