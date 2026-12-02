package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
)

const webEvidenceIssueLimit = 100

type backupEvidenceIssue struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Problem string `json:"problem"`
}

func (issue backupEvidenceIssue) KindLabel() string {
	switch issue.Kind {
	case "report_xml":
		return "XML original"
	case "report_html":
		return "HTML del informe"
	default:
		return "XML parcial"
	}
}

func (issue backupEvidenceIssue) ProblemLabel() string {
	if issue.Problem == "missing" {
		return "Ausente"
	}
	return "Huella distinta"
}

type backupEvidenceCheck struct {
	Verified   int                   `json:"verified"`
	Unrecorded int                   `json:"unrecorded"`
	Changed    int                   `json:"changed"`
	Missing    int                   `json:"missing"`
	Issues     []backupEvidenceIssue `json:"issues,omitempty"`
	Omitted    int                   `json:"omitted_issues,omitempty"`
}

func (check *backupEvidenceCheck) HasIssues() bool {
	return check != nil && (check.Changed != 0 || check.Missing != 0)
}

func (check *backupEvidenceCheck) addIssue(issue backupEvidenceIssue, limit int) {
	if limit > 0 && len(check.Issues) >= limit {
		check.Omitted++
		return
	}
	check.Issues = append(check.Issues, issue)
}

type backupEvidenceSource struct {
	kind, table, data, digest, filter string
}

func inspectBackupEvidence(ctx context.Context, path string, schema, issueLimit int) (*backupEvidenceCheck, error) {
	db, err := sql.Open("sqlite", historyBackupDSN(path))
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return inspectStoredEvidence(ctx, db, schema, issueLimit)
}

func inspectStoredEvidence(ctx context.Context, db *sql.DB, schema, issueLimit int) (*backupEvidenceCheck, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	sources := []backupEvidenceSource{
		{kind: "report_xml", table: "imports", data: "original_xml", digest: "xml_sha256"},
		{kind: "report_html", table: "imports", data: "report_html", digest: "html_sha256"},
		{kind: "partial_xml", table: "scan_runs", data: "partial_xml", digest: "''", filter: "WHERE partial_xml IS NOT NULL"},
	}
	if schema >= 13 {
		sources[2].digest = "partial_xml_sha256"
		sources[2].filter = "WHERE partial_xml IS NOT NULL OR partial_xml_sha256 != ''"
	}
	var result backupEvidenceCheck
	for _, source := range sources {
		if err := source.inspect(ctx, tx, &result, issueLimit); err != nil {
			return nil, err
		}
	}
	return &result, tx.Commit()
}

func (source backupEvidenceSource) inspect(ctx context.Context, tx *sql.Tx, result *backupEvidenceCheck, issueLimit int) error {
	// Los nombres de tabla y columna proceden de las consultas conocidas del historial.
	query := "SELECT id, coalesce(" + source.digest + ", ''), coalesce(octet_length(" + source.data + "), 0) FROM " +
		source.table + " " + source.filter + " ORDER BY id"
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, stored string
		var size int64
		if err := rows.Scan(&id, &stored, &size); err != nil {
			return err
		}
		switch {
		case size == 0:
			result.Missing++
			result.addIssue(backupEvidenceIssue{ID: id, Kind: source.kind, Problem: "missing"}, issueLimit)
		case stored == "":
			result.Unrecorded++
		default:
			actual, err := source.hash(ctx, tx, id, size)
			if err != nil {
				return err
			}
			if actual == stored {
				result.Verified++
			} else {
				result.Changed++
				result.addIssue(backupEvidenceIssue{ID: id, Kind: source.kind, Problem: "changed"}, issueLimit)
			}
		}
	}
	return rows.Err()
}

func (source backupEvidenceSource) hash(ctx context.Context, tx *sql.Tx, id string, length int64) (string, error) {
	const chunkSize int64 = 4 << 20
	query := "SELECT substr(CAST(" + source.data + " AS BLOB), ?, ?) FROM " + source.table + " WHERE id = ?"
	hash := sha256.New()
	for offset := int64(0); offset < length; offset += chunkSize {
		expected := min(chunkSize, length-offset)
		var data []byte
		if err := tx.QueryRowContext(ctx, query, offset+1, expected, id).Scan(&data); err != nil {
			return "", err
		}
		if int64(len(data)) != expected {
			return "", errors.New("no se pudo leer toda una evidencia guardada")
		}
		hash.Write(data)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
