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

func (filter historyFilter) selectEntries(entries []historyEntry) []historyEntry {
	if !filter.Active() {
		return entries
	}
	query := strings.ToLower(filter.Query)
	hostQuery := query
	if ip, err := netip.ParseAddr(query); err == nil {
		hostQuery = "\n" + ip.Unmap().String() + "\n"
	}
	var selected []historyEntry
	for _, entry := range entries {
		if (!filter.start.IsZero() && entry.ImportedAt.Before(filter.start)) ||
			(!filter.endExclusive.IsZero() && !entry.ImportedAt.Before(filter.endExclusive)) {
			continue
		}
		if (filter.Ports == "abiertos" && entry.OpenPorts == 0) || (filter.Ports == "sin-abiertos" && entry.OpenPorts != 0) {
			continue
		}
		if strings.Contains(strings.ToLower(entry.Source), query) || strings.Contains(strings.ToLower(entry.ID), query) ||
			strings.Contains(entry.HostSearch, hostQuery) {
			selected = append(selected, entry)
		}
	}
	return selected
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

func (filter historyFilter) pageLink(page int) string {
	query := url.Values{"pagina": {strconv.Itoa(page)}}
	for name, value := range map[string]string{"q": filter.Query, "desde": filter.From, "hasta": filter.To, "puertos": filter.Ports} {
		if value != "" {
			query.Set(name, value)
		}
	}
	return "/?" + query.Encode() + "#historial"
}

type homeHistory struct {
	Entries              []historyEntry
	Total                int
	Matched, Page, Pages int
	Previous, Next       string
	DataSize             string
	DBSize               string
	Filter               historyFilter
	FilterError          string
	Deleted              bool
}

func (a *app) homeHistory(r *http.Request, entries []historyEntry) homeHistory {
	var bytes int64
	for _, entry := range entries {
		bytes += entry.EvidenceBytes
	}
	view := homeHistory{Entries: entries, Total: len(entries), DataSize: formatByteSize(bytes)}
	if info, err := os.Stat(a.history.path); err == nil {
		view.DBSize = formatByteSize(info.Size())
	}
	page := 1
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		query := r.URL.Query()
		view.Deleted = query.Get("eliminado") == "1"
		filter, err := readHistoryFilter(query)
		view.Filter = filter
		if err == nil {
			view.Entries = filter.selectEntries(entries)
			if page, err = readHistoryPage(query.Get("pagina")); err != nil {
				view.FilterError = err.Error()
			}
		} else {
			view.FilterError = err.Error()
		}
	}
	view.Matched = len(view.Entries)
	view.Pages = max(1, (view.Matched+reportsPerPage-1)/reportsPerPage)
	view.Page = min(page, view.Pages)
	start := (view.Page - 1) * reportsPerPage
	view.Entries = view.Entries[start:min(start+reportsPerPage, view.Matched)]
	if view.Page > 1 {
		view.Previous = view.Filter.pageLink(view.Page - 1)
	}
	if view.Page < view.Pages {
		view.Next = view.Filter.pageLink(view.Page + 1)
	}
	return view
}

func (a *app) confirmReportDeletion(w http.ResponseWriter, r *http.Request) {
	entry, err := a.history.entry(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	view := struct {
		Entry historyEntry
		CSRF  string
	}{Entry: entry, CSRF: a.csrfKey}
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
