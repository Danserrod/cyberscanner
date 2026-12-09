package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

type hostIndexIssue struct {
	ReportID        string `json:"report_id"`
	MissingTerms    int    `json:"missing_terms"`
	ExtraTerms      int    `json:"extra_terms"`
	MetadataChanged bool   `json:"metadata_changed,omitempty"`
	XMLProblem      string `json:"xml_problem,omitempty"`
}

type hostIndexXMLCheck struct {
	Verified        int `json:"verified"`
	MetadataChanged int `json:"metadata_changed"`
	Missing         int `json:"missing"`
	Unrecorded      int `json:"unrecorded"`
	Changed         int `json:"changed"`
	Invalid         int `json:"invalid"`
	OverLimit       int `json:"over_limit"`
}

type hostIndexAudit struct {
	SchemaVersion     int                `json:"schema_version"`
	ReportsChecked    int                `json:"reports_checked"`
	ReportsWithIssues int                `json:"reports_with_issues"`
	MissingTerms      int                `json:"missing_terms"`
	ExtraTerms        int                `json:"extra_terms"`
	OrphanTerms       int                `json:"orphan_terms"`
	OmittedIssues     int                `json:"omitted_issues"`
	Issues            []hostIndexIssue   `json:"issues"`
	XML               *hostIndexXMLCheck `json:"xml_evidence,omitempty"`
}

func (audit hostIndexAudit) HasIssues() bool {
	return audit.ReportsWithIssues != 0 || audit.OrphanTerms != 0
}

func auditHistoryHostIndex(ctx context.Context, directory string, limit int, fromXML bool) (hostIndexAudit, error) {
	store, err := openHistoryReadOnly(ctx, directory)
	if err != nil {
		return hostIndexAudit{}, err
	}
	defer store.db.Close()
	return store.auditHostIndex(ctx, limit, fromXML)
}

func (store *historyStore) auditHostIndex(ctx context.Context, limit int, fromXML bool) (hostIndexAudit, error) {
	result := hostIndexAudit{SchemaVersion: 1, Issues: []hostIndexIssue{}}
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pragma_foreign_key_check('report_host_terms')`).Scan(&result.OrphanTerms); err != nil {
		return result, err
	}
	query := `SELECT id, host_search,
		(SELECT json_group_array(term) FROM report_host_terms WHERE report_id = imports.id)`
	var args []any
	if fromXML {
		result.XML = &hostIndexXMLCheck{}
		query += `, coalesce(octet_length(original_xml), 0),
			CASE WHEN octet_length(original_xml) <= ? THEN original_xml END, coalesce(xml_sha256, '')`
		args = append(args, maxXMLSize)
	}
	rows, err := tx.QueryContext(ctx, query+` FROM imports ORDER BY id`, args...)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, cached string
		var encoded []byte
		var source hostIndexXMLSource
		if fromXML {
			err = rows.Scan(&id, &cached, &encoded, &source.size, &source.data, &source.digest)
		} else {
			err = rows.Scan(&id, &cached, &encoded)
		}
		if err != nil {
			return result, err
		}
		result.ReportsChecked++
		issue := hostIndexIssue{ReportID: id}
		expected := cached
		if fromXML {
			expected, issue.XMLProblem = result.XML.expectedTerms(source)
			issue.MetadataChanged = issue.XMLProblem == "" && expected != cached
			if issue.MetadataChanged {
				result.XML.MetadataChanged++
			}
		}
		if issue.XMLProblem == "" {
			var indexed []string
			if err := json.Unmarshal(encoded, &indexed); err != nil {
				return result, err
			}
			issue.MissingTerms, issue.ExtraTerms = compareHostIndexTerms(reportHostSearchTerms(expected), indexed)
		}
		if issue.MissingTerms+issue.ExtraTerms == 0 && !issue.MetadataChanged && issue.XMLProblem == "" {
			continue
		}
		result.ReportsWithIssues++
		result.MissingTerms += issue.MissingTerms
		result.ExtraTerms += issue.ExtraTerms
		if limit > 0 && len(result.Issues) >= limit {
			result.OmittedIssues++
			continue
		}
		result.Issues = append(result.Issues, issue)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	return result, tx.Commit()
}

type hostIndexXMLSource struct {
	size   int64
	data   []byte
	digest string
}

func (check *hostIndexXMLCheck) expectedTerms(source hostIndexXMLSource) (terms, problem string) {
	if source.size > maxXMLSize {
		check.OverLimit++
		return "", "over_limit"
	}
	inventory, err := verifiedReportInventory(source.data, nil, source.digest)
	switch {
	case errors.Is(err, errArtifactMissing):
		check.Missing++
		return "", "missing"
	case errors.Is(err, errArtifactHashMissing):
		check.Unrecorded++
		return "", "unrecorded"
	case errors.Is(err, errArtifactMismatch):
		check.Changed++
		return "", "changed"
	case err != nil:
		check.Invalid++
		return "", "invalid"
	default:
		check.Verified++
		return inventoryHostSearch(inventory), ""
	}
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
