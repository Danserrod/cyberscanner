package main

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type historyFilter struct {
	Query, From, To, Ports string
	BySize                 bool
	start, endExclusive    time.Time
}

func (filter historyFilter) Active() bool {
	return filter.Query != "" || filter.From != "" || filter.To != "" || filter.Ports != ""
}

func readHistoryFilter(query url.Values) (historyFilter, error) {
	filter := historyFilter{
		Query: strings.TrimSpace(query.Get("q")), From: query.Get("desde"), To: query.Get("hasta"), Ports: query.Get("puertos"),
	}
	if utf8.RuneCountInString(filter.Query) > 160 {
		return filter, errors.New("Escribe hasta 160 caracteres en la búsqueda.")
	}
	switch query.Get("orden") {
	case "":
	case "tamano":
		filter.BySize = true
	default:
		return filter, errors.New("Elige un orden de la lista.")
	}
	var err error
	filter.start, filter.endExclusive, err = parseHistoryDates(filter.From, filter.To)
	if err != nil {
		return filter, err
	}
	switch filter.Ports {
	case "", "abiertos", "sin-abiertos":
		return filter, nil
	default:
		return filter, errors.New("Elige un filtro de puertos válido.")
	}
}

func parseHistoryDates(from, to string) (start, endExclusive time.Time, err error) {
	if from != "" {
		start, err = time.Parse(time.DateOnly, from)
		if err != nil {
			return start, endExclusive, errors.New("La fecha inicial no es válida.")
		}
	}
	if to != "" {
		end, err := time.Parse(time.DateOnly, to)
		if err != nil {
			return start, endExclusive, errors.New("La fecha final no es válida.")
		}
		if !start.IsZero() && end.Before(start) {
			return start, endExclusive, errors.New("La fecha final debe ser igual o posterior a la inicial.")
		}
		endExclusive = end.AddDate(0, 0, 1)
	}
	return start, endExclusive, nil
}

func (filter historyFilter) sqlConditions() (string, []any) {
	var clauses []string
	var args []any
	if !filter.start.IsZero() {
		clauses = append(clauses, "imported_at >= ?")
		args = append(args, filter.start.UnixMilli())
	}
	if !filter.endExclusive.IsZero() {
		clauses = append(clauses, "imported_at < ?")
		args = append(args, filter.endExclusive.UnixMilli())
	}
	switch filter.Ports {
	case "abiertos":
		clauses = append(clauses, "open_ports != 0")
	case "sin-abiertos":
		clauses = append(clauses, "open_ports = 0")
	}
	if filter.Query != "" {
		query := strings.ToLower(filter.Query)
		hostQuery := query
		matchHost := "instr(host_search, ?) > 0"
		if ip, err := netip.ParseAddr(query); err == nil {
			hostQuery = ip.Unmap().String()
			matchHost = "id IN (SELECT report_id FROM report_host_terms WHERE term = ?)"
		}
		clauses = append(clauses, `(instr(cyberscanner_lower(source), ?) > 0 OR
			instr(cyberscanner_lower(id), ?) > 0 OR `+matchHost+` OR id IN (
				SELECT report_id FROM scan_runs WHERE report_id IS NOT NULL AND (
					instr(cyberscanner_lower(profile_name), ?) > 0 OR
					CASE WHEN json_valid(invocation) THEN instr(json_extract(invocation, '$.target_name'), ?) > 0 END
				)
			))`)
		args = append(args, query, query, hostQuery, query, query)
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

const reportsPerPage = 25

func readHistoryPage(value string) (int, error) {
	if value == "" {
		return 1, nil
	}
	number, err := strconv.ParseInt(value, 10, 32)
	if err != nil || number < 1 {
		return 1, errors.New("Elige un número de página válido.")
	}
	return int(number), nil
}

func (filter historyFilter) queryValues() url.Values {
	query := make(url.Values)
	for name, value := range map[string]string{"q": filter.Query, "desde": filter.From, "hasta": filter.To, "puertos": filter.Ports} {
		if value != "" {
			query.Set(name, value)
		}
	}
	if filter.BySize {
		query.Set("orden", "tamano")
	}
	return query
}

func (filter historyFilter) pageLink(page int) string {
	query := filter.queryValues()
	query.Set("pagina", strconv.Itoa(page))
	return "/?" + query.Encode() + "#historial"
}

type homeHistory struct {
	reportList
	Previous, Next   string
	DataSize, DBSize string
	Filter           historyFilter
	FilterError      string
	Deleted          bool
	Imported         int
}

func (view homeHistory) ReportListCSVURL() string {
	return (&url.URL{Path: "/historial/informes.csv", RawQuery: view.Filter.queryValues().Encode()}).String()
}

func (a *app) homeHistory(r *http.Request) (homeHistory, error) {
	var view homeHistory
	query := r.URL.Query()
	var effective historyFilter
	page := 1
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		view.Deleted = query.Get("eliminado") == "1"
		if value, err := strconv.Atoi(query.Get("importados")); err == nil && value > 1 && value <= maxImportBatch {
			view.Imported = value
		}
		filter, err := readHistoryFilter(query)
		view.Filter = filter
		if err == nil {
			effective = filter
			page, err = readHistoryPage(query.Get("pagina"))
		}
		if err != nil {
			view.FilterError = err.Error()
		}
	}
	list, err := a.history.reportPage(r.Context(), effective, page)
	if err != nil {
		return homeHistory{}, err
	}
	view.reportList = list
	view.DataSize = formatByteSize(list.EvidenceBytes)
	if info, err := os.Stat(a.history.path); err == nil {
		view.DBSize = formatByteSize(info.Size())
	}
	if view.Page > 1 {
		view.Previous = view.Filter.pageLink(view.Page - 1)
	}
	if view.Page < view.Pages {
		view.Next = view.Filter.pageLink(view.Page + 1)
	}
	return view, nil
}

func (a *app) confirmReportDeletion(w http.ResponseWriter, r *http.Request) {
	entry, err := a.history.entry(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	var hasRun bool
	if err := a.history.db.QueryRowContext(r.Context(),
		"SELECT EXISTS(SELECT 1 FROM scan_runs WHERE report_id = ?)", entry.ID).Scan(&hasRun); err != nil {
		serverError(w, err)
		return
	}
	view := struct {
		Entry  historyEntry
		CSRF   string
		HasRun bool
	}{Entry: entry, CSRF: a.csrfKey, HasRun: hasRun}
	renderPage(w, http.StatusOK, "delete-report.html", view)
}

func (a *app) deleteReport(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	err := a.history.deleteReport(r.Context(), r.PathValue("id"))
	if !respondLookupError(w, r, err) {
		http.Redirect(w, r, "/?eliminado=1#historial", http.StatusSeeOther)
	}
}
