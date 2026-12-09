package main

import (
	"context"
	"database/sql"
	"encoding/json"
)

type hostIndexIssue struct {
	ReportID     string `json:"report_id"`
	MissingTerms int    `json:"missing_terms"`
	ExtraTerms   int    `json:"extra_terms"`
}

type hostIndexAudit struct {
	SchemaVersion     int              `json:"schema_version"`
	ReportsChecked    int              `json:"reports_checked"`
	ReportsWithIssues int              `json:"reports_with_issues"`
	MissingTerms      int              `json:"missing_terms"`
	ExtraTerms        int              `json:"extra_terms"`
	OrphanTerms       int              `json:"orphan_terms"`
	OmittedIssues     int              `json:"omitted_issues"`
	Issues            []hostIndexIssue `json:"issues"`
}

func (audit hostIndexAudit) HasIssues() bool {
	return audit.ReportsWithIssues != 0 || audit.OrphanTerms != 0
}

func auditHistoryHostIndex(ctx context.Context, directory string, limit int) (hostIndexAudit, error) {
	store, err := openHistoryReadOnly(ctx, directory)
	if err != nil {
		return hostIndexAudit{}, err
	}
	defer store.db.Close()
	return store.auditHostIndex(ctx, limit)
}

func (store *historyStore) auditHostIndex(ctx context.Context, limit int) (hostIndexAudit, error) {
	result := hostIndexAudit{SchemaVersion: 1, Issues: []hostIndexIssue{}}
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pragma_foreign_key_check('report_host_terms')`).Scan(&result.OrphanTerms); err != nil {
		return result, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, host_search,
		(SELECT json_group_array(term) FROM report_host_terms WHERE report_id = imports.id)
		FROM imports ORDER BY id`)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, cached string
		var encoded []byte
		if err := rows.Scan(&id, &cached, &encoded); err != nil {
			return result, err
		}
		var indexed []string
		if err := json.Unmarshal(encoded, &indexed); err != nil {
			return result, err
		}
		result.ReportsChecked++
		missing, extra := compareHostIndexTerms(reportHostSearchTerms(cached), indexed)
		if missing+extra == 0 {
			continue
		}
		result.ReportsWithIssues++
		result.MissingTerms += missing
		result.ExtraTerms += extra
		if limit > 0 && len(result.Issues) >= limit {
			result.OmittedIssues++
			continue
		}
		result.Issues = append(result.Issues, hostIndexIssue{ReportID: id, MissingTerms: missing, ExtraTerms: extra})
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	return result, tx.Commit()
}

func compareHostIndexTerms(expected, indexed []string) (missing, extra int) {
	terms := make(map[string]struct{}, len(expected))
	for _, term := range expected {
		terms[term] = struct{}{}
	}
	for _, term := range indexed {
		if _, ok := terms[term]; !ok {
			extra++
		}
		delete(terms, term)
	}
	return len(terms), extra
}
