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
	Target, PDFURL, JSONURL         string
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
	var target netip.Addr
	var targetErr error
	if page.Target != "" {
		target, targetErr = netip.ParseAddr(page.Target)
		if targetErr != nil || target.Zone() != "" {
			targetErr = errors.New("Introduce una dirección IPv4 o IPv6 individual para la comparación.")
		} else {
			target = target.Unmap()
			page.Target = target.String()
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
	if err := errors.Join(filterErr, numberErr, targetErr); err != nil {
		page.Error = err.Error()
		renderPage(w, http.StatusUnprocessableEntity, "compare.html", page)
		return
	}
	if choosing {
		renderPage(w, http.StatusOK, "compare.html", page)
		return
	}
	if page.BaseID == "" || page.CurrentID == "" || page.BaseID == page.CurrentID {
		page.Error = "Selecciona dos informes diferentes."
		renderPage(w, http.StatusUnprocessableEntity, "compare.html", page)
		return
	}
	if base.ID == "" || current.ID == "" {
		a.renderCompareError(w, page, sql.ErrNoRows)
		return
	}
	baseInventory, err := a.comparisonInventory(ctx, base.ID)
	if a.renderCompareError(w, page, err) {
		return
	}
	currentInventory, err := a.comparisonInventory(ctx, current.ID)
	if a.renderCompareError(w, page, err) {
		return
	}
	if target.IsValid() {
		baseInventory.Hosts = hostsAtAddress(baseInventory, target)
		currentInventory.Hosts = hostsAtAddress(currentInventory, target)
		if len(baseInventory.Hosts) == 0 && len(currentInventory.Hosts) == 0 {
			page.Error = "Los informes elegidos carecen de observaciones para esa dirección."
			renderPage(w, http.StatusUnprocessableEntity, "compare.html", page)
			return
		}
	}
	page.BaseReport = describeComparisonReport(base, baseInventory)
	page.CurrentReport = describeComparisonReport(current, currentInventory)
	result := compareInventories(baseInventory, currentInventory)
	name := "comparacion-" + base.ID + "-" + current.ID
	if target.IsValid() {
		name += "-" + strings.ReplaceAll(target.String(), ":", "-")
	}
	switch query.Get("formato") {
	case "pdf":
		data, err := comparisonPDF(page.BaseReport, page.CurrentReport, result, target)
		if err != nil {
			serverError(w, err)
			return
		}
		downloadPDF(w, name+".pdf", data)
		return
	case "json":
		data, err := comparisonJSON(page.BaseReport, page.CurrentReport, result, target)
		if err != nil {
			serverError(w, err)
			return
		}
		download(w, name+".json", append(data, '\n'))
		return
	}
	page.Result = &result
	link := comparisonLink(base.ID, current.ID, target)
	page.PDFURL, page.JSONURL = link+"&formato=pdf", link+"&formato=json"
	renderPage(w, http.StatusOK, "compare.html", page)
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

func (a *app) comparisonInventory(ctx context.Context, id string) (inventory, error) {
	var xml, greetingData []byte
	var hash string
	err := a.history.db.QueryRowContext(ctx, `SELECT original_xml, greeting_services, xml_sha256 FROM imports WHERE id = ?`, id).Scan(&xml, &greetingData, &hash)
	if err != nil {
		return inventory{}, err
	}
	return verifiedReportInventory(xml, greetingData, hash)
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
