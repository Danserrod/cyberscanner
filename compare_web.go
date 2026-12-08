package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

type comparisonReport struct {
	Entry          historyEntry
	Date, Status   string
	ObservedAt     time.Time
	HasGroupedOpen bool
}

type comparisonPage struct {
	reportList
	BaseID, CurrentID, Query, Error string
	Target, PDFURL, JSONURL, CSVURL string
	Previous, Next                  int
	BaseReport, CurrentReport       comparisonReport
	Result                          *inventoryComparison
}

func (a *app) compareReports(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	query := r.URL.Query()
	filter, filterErr := readHistoryFilter(url.Values{"q": {query.Get("q")}})
	number, numberErr := readHistoryPage(query.Get("pagina"))
	page := comparisonPage{
		Query: filter.Query, Target: strings.TrimSpace(query.Get("ip")),
		BaseID: query.Get("base"), CurrentID: query.Get("comparado"),
	}
	target, targetErr := readComparisonTarget(page.Target)
	if target.IsValid() {
		page.Target = target.String()
	}
	requestErr := errors.Join(filterErr, numberErr, targetErr)
	format := query.Get("formato")
	canCompare := page.BaseID != "" && page.CurrentID != "" && page.BaseID != page.CurrentID
	isDownload := canCompare && requestErr == nil && !query.Has("pagina") && (format == "pdf" || format == "json" || format == "csv")
	var comparison storedComparison
	var compareErr error
	if isDownload {
		comparison, compareErr = a.history.compareStoredReports(ctx, page.BaseID, page.CurrentID, target)
		if compareErr == nil {
			downloadComparison(w, comparison, target, format)
			return
		}
	}
	if filterErr != nil {
		filter = historyFilter{}
	}
	list, err := a.history.reportPage(ctx, filter, number)
	if err != nil {
		serverError(w, err)
		return
	}
	page.reportList = list
	if page.Page > 1 {
		page.Previous = page.Page - 1
	}
	if page.Page < page.Pages {
		page.Next = page.Page + 1
	}
	choosing := query.Has("pagina") || (!query.Has("base") && !query.Has("comparado"))
	if !query.Has("base") && !query.Has("comparado") && len(list.Entries) >= 2 {
		page.BaseID, page.CurrentID = list.Entries[1].ID, list.Entries[0].ID
	}
	base, current, err := a.comparisonChoices(ctx, &page)
	if err != nil {
		serverError(w, err)
		return
	}
	if requestErr != nil {
		page.Error = requestErr.Error()
		renderPage(w, http.StatusUnprocessableEntity, "compare.html", page)
		return
	}
	if choosing {
		renderPage(w, http.StatusOK, "compare.html", page)
		return
	}
	if !canCompare {
		page.Error = "Selecciona dos informes diferentes."
		renderPage(w, http.StatusUnprocessableEntity, "compare.html", page)
		return
	}
	if base.ID == "" || current.ID == "" {
		a.renderCompareError(w, page, sql.ErrNoRows)
		return
	}
	if !isDownload {
		comparison, compareErr = a.history.compareStoredReports(ctx, base.ID, current.ID, target)
	}
	if a.renderCompareError(w, page, compareErr) {
		return
	}
	page.BaseReport, page.CurrentReport = comparison.Base, comparison.Current
	page.Result = &comparison.Result
	link := comparisonLink(base.ID, current.ID, target)
	page.PDFURL, page.JSONURL = link+"&formato=pdf", link+"&formato=json"
	page.CSVURL = link + "&formato=csv"
	renderPage(w, http.StatusOK, "compare.html", page)
}

func downloadComparison(w http.ResponseWriter, comparison storedComparison, target netip.Addr, format string) {
	name := "comparacion-" + comparison.Base.Entry.ID + "-" + comparison.Current.Entry.ID
	if target.IsValid() {
		name += "-" + strings.ReplaceAll(target.String(), ":", "-")
	}
	switch format {
	case "pdf":
		data, err := comparisonPDF(comparison.Base, comparison.Current, comparison.Result, target)
		if err != nil {
			serverError(w, err)
			return
		}
		downloadPDF(w, name+".pdf", data)
		return
	case "csv":
		data, err := comparisonCSV(comparison.Base, comparison.Current, comparison.Result, target)
		if err != nil {
			serverError(w, err)
			return
		}
		downloadAttachment(w, name+".csv", "text/csv; charset=utf-8", data)
		return
	}
	data, err := comparisonJSON(comparison.Base, comparison.Current, comparison.Result, target)
	if err != nil {
		serverError(w, err)
		return
	}
	download(w, name+".json", append(data, '\n'))
}

func comparisonLink(base, current string, target netip.Addr) string {
	query := url.Values{"base": {base}, "comparado": {current}}
	if target.IsValid() {
		query.Set("ip", target.String())
	}
	return "/comparar?" + query.Encode()
}

func (a *app) comparisonChoices(ctx context.Context, page *comparisonPage) (base, current historyEntry, err error) {
	for _, choice := range []struct {
		id    string
		entry *historyEntry
	}{{page.BaseID, &base}, {page.CurrentID, &current}} {
		if choice.id == "" {
			continue
		}
		index := slices.IndexFunc(page.Entries, func(entry historyEntry) bool { return entry.ID == choice.id })
		if index >= 0 {
			*choice.entry = page.Entries[index]
			continue
		}
		entry, err := a.history.entry(ctx, choice.id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return base, current, err
		}
		page.Entries = append(page.Entries, entry)
		*choice.entry = entry
	}
	return base, current, nil
}

func (a *app) renderCompareError(w http.ResponseWriter, page comparisonPage, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, sql.ErrNoRows):
		page.Error = "Alguno de los informes elegidos ya no está disponible en el historial."
		renderPage(w, http.StatusNotFound, "compare.html", page)
	case isArtifactError(err):
		page.Error = err.Error()
		renderPage(w, http.StatusConflict, "compare.html", page)
	case errors.Is(err, errComparisonNoObservations):
		page.Error = err.Error()
		renderPage(w, http.StatusUnprocessableEntity, "compare.html", page)
	case errors.Is(err, errInvalidInventory):
		page.Error = "No se pudo interpretar el XML original de uno de los informes."
		renderPage(w, http.StatusUnprocessableEntity, "compare.html", page)
	default:
		serverError(w, err)
	}
	return true
}

func describeComparisonReport(entry historyEntry, inv inventory) comparisonReport {
	report := comparisonReport{Entry: entry, Date: inv.startedAt(), Status: inv.sourceStatus(), ObservedAt: inv.startTime()}
	for _, host := range inv.Hosts {
		for _, group := range host.Grouped {
			if group.State == "open" && group.Count > 0 {
				report.HasGroupedOpen = true
				return report
			}
		}
	}
	return report
}
