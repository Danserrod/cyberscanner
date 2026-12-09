package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const scanRunsPerPage = 25

var scanRunStates = []string{"en curso", "completado", "cancelado", "fallido", "tiempo agotado", "interrumpido"}

type scanRunFilter struct {
	Target, State, From, To, Profile string
	ip                               netip.Addr
	name                             string
	start, endExclusive              time.Time
}

func (filter scanRunFilter) Active() bool {
	return filter.Target != "" || filter.State != "" || filter.From != "" || filter.To != "" || filter.Profile != ""
}

type scanRunList struct {
	Jobs                        []scanJob
	Total, Matched, Page, Pages int
}

type scanRunListItem struct {
	ID             string    `json:"id"`
	Target         string    `json:"target"`
	TargetName     string    `json:"target_name,omitempty"`
	State          string    `json:"state"`
	Profile        string    `json:"profile,omitempty"`
	StartedAt      time.Time `json:"started_at"`
	FinishedAt     time.Time `json:"finished_at,omitzero"`
	DurationMillis *int64    `json:"duration_ms,omitempty"`
	ReportID       string    `json:"report_id,omitempty"`
	HasPartialXML  bool      `json:"has_partial_xml"`
	EvidenceBytes  int64     `json:"evidence_bytes"`
}

type scanRunListDocument struct {
	SchemaVersion int               `json:"schema_version"`
	Total         int               `json:"total"`
	Matched       int               `json:"matched"`
	Page          int               `json:"page"`
	Pages         int               `json:"pages"`
	Runs          []scanRunListItem `json:"runs"`
}

func (list scanRunList) document() scanRunListDocument {
	document := scanRunListDocument{
		SchemaVersion: 1, Total: list.Total, Matched: list.Matched, Page: list.Page, Pages: list.Pages,
		Runs: make([]scanRunListItem, 0, len(list.Jobs)),
	}
	for _, job := range list.Jobs {
		document.Runs = append(document.Runs, job.listItem())
	}
	return document
}

func (job scanJob) listItem() scanRunListItem {
	item := scanRunListItem{
		ID: job.ID, Target: job.Spec.Target.String(), State: job.State, Profile: job.Spec.ProfileName,
		StartedAt: job.StartedAt.UTC(), ReportID: job.ReportID, HasPartialXML: job.HasPartialXML,
		EvidenceBytes: job.EvidenceBytes,
	}
	if job.Invocation != nil {
		item.TargetName = job.Invocation.TargetName
	}
	if !job.FinishedAt.IsZero() {
		item.FinishedAt = job.FinishedAt.UTC()
		millis := job.durationMillis()
		item.DurationMillis = &millis
	}
	return item
}

type scanRunPage struct {
	scanRunList
	Filter                scanRunFilter
	States                []string
	Error, Previous, Next string
	JSON, CSV             string
	Deleted               bool
}

func readScanRunFilter(query url.Values) (scanRunFilter, error) {
	filter := scanRunFilter{
		Target: strings.TrimSpace(query.Get("objetivo")), State: query.Get("estado"),
		From: query.Get("desde"), To: query.Get("hasta"), Profile: strings.TrimSpace(query.Get("perfil")),
	}
	if filter.Target != "" {
		if ip, err := netip.ParseAddr(filter.Target); err == nil && ip.Zone() == "" {
			filter.ip = ip.Unmap()
		} else if name, err := normalizeTargetName(filter.Target); err == nil {
			filter.name = name
		} else {
			return filter, errors.New("Introduce una dirección IPv4 o IPv6 válida o un nombre DNS completo.")
		}
	}
	if filter.State != "" && !slices.Contains(scanRunStates, filter.State) {
		return filter, errors.New("Elige un estado de la lista.")
	}
	if !utf8.ValidString(filter.Profile) || utf8.RuneCountInString(filter.Profile) > maxProfileName {
		return filter, errors.New("El nombre de perfil admite hasta 64 caracteres.")
	}
	var err error
	filter.start, filter.endExclusive, err = parseHistoryDates(filter.From, filter.To)
	return filter, err
}

func (filter scanRunFilter) sqlConditions() (string, []any) {
	var clauses []string
	var parameters []any
	if filter.ip.IsValid() {
		clauses = append(clauses, "target = ?")
		parameters = append(parameters, filter.ip.String())
	}
	if filter.name != "" {
		clauses = append(clauses, "CASE WHEN json_valid(invocation) THEN json_extract(invocation, '$.target_name') END = ?")
		parameters = append(parameters, filter.name)
	}
	if filter.State != "" {
		clauses = append(clauses, "state = ?")
		parameters = append(parameters, filter.State)
	}
	if filter.Profile != "" {
		clauses = append(clauses, "cyberscanner_lower(profile_name) = ?")
		parameters = append(parameters, strings.ToLower(filter.Profile))
	}
	if !filter.start.IsZero() {
		clauses = append(clauses, "started_at >= ?")
		parameters = append(parameters, filter.start.UnixMilli())
	}
	if !filter.endExclusive.IsZero() {
		clauses = append(clauses, "started_at < ?")
		parameters = append(parameters, filter.endExclusive.UnixMilli())
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), parameters
}

func (store *historyStore) scanRuns(ctx context.Context, filter scanRunFilter, page int) (scanRunList, error) {
	var jobs []scanJob
	list, err := store.visitScanRuns(ctx, filter, max(1, page), func(job scanJob) error {
		jobs = append(jobs, job)
		return nil
	})
	if err != nil {
		return scanRunList{}, err
	}
	list.Jobs = jobs
	return list, nil
}

func (store *historyStore) visitScanRuns(ctx context.Context, filter scanRunFilter, page int, visit func(scanJob) error) (scanRunList, error) {
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return scanRunList{}, err
	}
	defer tx.Rollback()

	const countQuery = "SELECT count(*) FROM scan_runs"
	var list scanRunList
	limit, offset := -1, 0
	where, arguments := filter.sqlConditions()
	if page > 0 {
		if err := tx.QueryRowContext(ctx, countQuery).Scan(&list.Total); err != nil {
			return scanRunList{}, err
		}
		list.Matched = list.Total
		if where != "" {
			if err := tx.QueryRowContext(ctx, countQuery+where, arguments...).Scan(&list.Matched); err != nil {
				return scanRunList{}, err
			}
		}
		list.Pages = max(1, (list.Matched+scanRunsPerPage-1)/scanRunsPerPage)
		list.Page = min(page, list.Pages)
		limit, offset = scanRunsPerPage, (list.Page-1)*scanRunsPerPage
	}
	rows, err := tx.QueryContext(ctx, selectScanRun+where+" ORDER BY started_at DESC, rowid DESC LIMIT ? OFFSET ?",
		append(arguments, limit, offset)...)
	if err != nil {
		return scanRunList{}, err
	}
	defer rows.Close()
	for rows.Next() {
		job, err := readScanRun(rows)
		if err != nil {
			return scanRunList{}, err
		}
		if err := visit(job); err != nil {
			return scanRunList{}, err
		}
	}
	if err := rows.Err(); err != nil {
		return scanRunList{}, err
	}
	return list, tx.Commit()
}

func (filter scanRunFilter) urlQuery(page int) url.Values {
	query := make(url.Values)
	if page > 0 {
		query.Set("pagina", strconv.Itoa(page))
	}
	for name, value := range map[string]string{
		"objetivo": filter.Target, "estado": filter.State, "desde": filter.From, "hasta": filter.To, "perfil": filter.Profile,
	} {
		if value != "" {
			query.Set(name, value)
		}
	}
	return query
}

func (filter scanRunFilter) pageLink(page int) string {
	return "/escaneos?" + filter.urlQuery(page).Encode()
}

func (a *app) listScans(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	view := scanRunPage{States: scanRunStates, Deleted: query.Get("eliminada") == "1"}
	var err error
	view.Filter, err = readScanRunFilter(query)
	if err != nil {
		view.Error = err.Error()
		renderPage(w, http.StatusUnprocessableEntity, "scan-runs.html", view)
		return
	}
	page, err := readHistoryPage(query.Get("pagina"))
	if err != nil {
		view.Error = err.Error()
		renderPage(w, http.StatusUnprocessableEntity, "scan-runs.html", view)
		return
	}

	if query.Get("formato") == "csv" {
		if query.Get("pagina") == "" {
			page = 0
		}
		data, err := a.history.scanRunsCSV(r.Context(), view.Filter, page)
		if err != nil {
			serverError(w, err)
			return
		}
		downloadAttachment(w, "historial-ejecuciones.csv", "text/csv; charset=utf-8", data)
		return
	}

	view.scanRunList, err = a.history.scanRuns(r.Context(), view.Filter, page)
	if err != nil {
		serverError(w, err)
		return
	}
	if query.Get("formato") == "json" {
		data, err := json.Marshal(view.document())
		if err != nil {
			serverError(w, err)
			return
		}
		download(w, "ejecuciones.json", append(data, '\n'))
		return
	}
	export := view.Filter.urlQuery(view.Page)
	export.Set("formato", "json")
	view.JSON = "/escaneos?" + export.Encode()
	export = view.Filter.urlQuery(0)
	export.Set("formato", "csv")
	view.CSV = "/escaneos?" + export.Encode()
	if view.Page > 1 {
		view.Previous = view.Filter.pageLink(view.Page - 1)
	}
	if view.Page < view.Pages {
		view.Next = view.Filter.pageLink(view.Page + 1)
	}
	renderPage(w, http.StatusOK, "scan-runs.html", view)
}
