package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
)

const webEvidenceIssueLimit = 100
const backupEvidenceChunkSize int64 = 4 << 20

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
	stored := "coalesce(" + source.digest + ", '')"
	size := "octet_length(" + source.data + ")"
	raw := "CAST(" + source.data + " AS BLOB)"
	query := "SELECT id, " + stored + ", coalesce(" + size + ", 0), CASE WHEN " + stored +
		" != '' AND " + size + " <= ? THEN " + raw + " END FROM " + source.table + " " + source.filter + " ORDER BY id"
	chunks, err := tx.PrepareContext(ctx, "SELECT substr("+raw+", ?, ?) FROM "+source.table+" WHERE id = ?")
	if err != nil {
		return err
	}
	defer chunks.Close()
	rows, err := tx.QueryContext(ctx, query, backupEvidenceChunkSize)
	if err != nil {
		return err
	}
	defer rows.Close()
	var id, expectedHash string
	var sizeBytes int64
	var inline []byte
	for rows.Next() {
		if err := rows.Scan(&id, &expectedHash, &sizeBytes, &inline); err != nil {
			return err
		}
		switch {
		case sizeBytes == 0:
			result.Missing++
			result.addIssue(backupEvidenceIssue{ID: id, Kind: source.kind, Problem: "missing"}, issueLimit)
		case expectedHash == "":
			result.Unrecorded++
		default:
			actual, err := hashBackupEvidence(ctx, chunks, id, sizeBytes, inline)
			if err != nil {
				return err
			}
			if actual == expectedHash {
				result.Verified++
			} else {
				result.Changed++
				result.addIssue(backupEvidenceIssue{ID: id, Kind: source.kind, Problem: "changed"}, issueLimit)
			}
		}
	}
	return rows.Err()
}

func hashBackupEvidence(ctx context.Context, chunks *sql.Stmt, id string, length int64, inline []byte) (string, error) {
	if length <= backupEvidenceChunkSize {
		if int64(len(inline)) != length {
			return "", errors.New("no se pudo leer toda una evidencia guardada")
		}
		return sha256Hex(inline), nil
	}
	hash := sha256.New()
	for offset := int64(0); offset < length; offset += backupEvidenceChunkSize {
		expected := min(backupEvidenceChunkSize, length-offset)
		var data []byte
		if err := chunks.QueryRowContext(ctx, offset+1, expected, id).Scan(&data); err != nil {
			return "", err
		}
		if int64(len(data)) != expected {
			return "", errors.New("no se pudo leer toda una evidencia guardada")
		}
		hash.Write(data)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
