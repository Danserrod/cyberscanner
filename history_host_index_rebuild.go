package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"unicode/utf8"
)

type hostIndexRebuild struct {
	SchemaVersion     int `json:"schema_version"`
	ReportsIndexed    int `json:"reports_indexed"`
	TermsIndexed      int `json:"terms_indexed"`
	RefreshedMetadata int `json:"refreshed_metadata,omitempty"`
}

type hostIndexRebuildEvidenceError struct {
	id    string
	cause error
}

func (err *hostIndexRebuildEvidenceError) Error() string {
	return fmt.Sprintf("comprobar el XML del informe %s: %v", err.id, err.cause)
}

func (err *hostIndexRebuildEvidenceError) Unwrap() error { return err.cause }

func rebuildHostIndex(ctx context.Context, directory string, fromEvidence bool) (hostIndexRebuild, error) {
	result := hostIndexRebuild{SchemaVersion: 1}
	path, err := filepath.Abs(filepath.Join(directory, historyFilename))
	if err != nil {
		return result, err
	}
	db, err := sql.Open("sqlite", historyMaintenanceDSN(path))
	if err != nil {
		return result, err
	}
	defer db.Close()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var schema int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
		return result, err
	}
	if schema != historySchemaVersion {
		return result, errors.New("Abre el historial con esta versión de CyberScanner para actualizarlo antes de reconstruir el índice.")
	}
	if err := validateHistoryObjects(ctx, tx, schema); err != nil {
		return result, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM report_host_terms"); err != nil {
		return result, err
	}
	insert, err := tx.PrepareContext(ctx, insertReportHostTermsSQL)
	if err != nil {
		return result, err
	}
	defer insert.Close()
	if fromEvidence {
		result.ReportsIndexed, result.RefreshedMetadata, err = rebuildHostTermsFromEvidence(ctx, tx, insert)
	} else {
		result.ReportsIndexed, err = rebuildCachedHostTerms(ctx, tx, insert)
	}
	if err != nil {
		return result, err
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM report_host_terms").Scan(&result.TermsIndexed); err != nil {
		return result, err
	}
	return result, tx.Commit()
}

func rebuildCachedHostTerms(ctx context.Context, tx *sql.Tx, insert *sql.Stmt) (int, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, host_search FROM imports ORDER BY id")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var id, search string
		if err := rows.Scan(&id, &search); err != nil {
			return 0, err
		}
		if !utf8.ValidString(search) {
			return 0, fmt.Errorf("Los términos guardados del informe %s contienen texto ilegible.", id)
		}
		if err := insertReportHostTerms(ctx, insert.ExecContext, id, search); err != nil {
			return 0, err
		}
		count++
	}
	return count, rows.Err()
}

func rebuildHostTermsFromEvidence(ctx context.Context, tx *sql.Tx, insert *sql.Stmt) (count, refreshed int, err error) {
	read, err := tx.PrepareContext(ctx, `SELECT id, host_search, xml_sha256,
		CASE WHEN octet_length(original_xml) <= ?2 THEN original_xml END
		FROM imports WHERE id > ?1 ORDER BY id LIMIT 1`)
	if err != nil {
		return 0, 0, err
	}
	defer read.Close()
	var after string
	for {
		var id, search, digest string
		var original []byte
		err := read.QueryRowContext(ctx, after, maxXMLSize).Scan(&id, &search, &digest, &original)
		if errors.Is(err, sql.ErrNoRows) {
			return count, refreshed, nil
		}
		if err != nil {
			return 0, 0, err
		}
		after = id
		inventory, err := verifiedReportInventory(original, nil, digest)
		if err != nil {
			return 0, 0, &hostIndexRebuildEvidenceError{id: id, cause: err}
		}
		calculated := inventoryHostSearch(inventory)
		if calculated != search {
			if _, err := tx.ExecContext(ctx, "UPDATE imports SET host_search = ? WHERE id = ?", calculated, id); err != nil {
				return 0, 0, err
			}
			refreshed++
		}
		if err := insertReportHostTerms(ctx, insert.ExecContext, id, calculated); err != nil {
			return 0, 0, err
		}
		count++
	}
}
