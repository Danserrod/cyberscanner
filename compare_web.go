package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
)

type comparisonReport struct {
	Entry          historyEntry
	Date, Status   string
	HasGroupedOpen bool
}

type comparisonPage struct {
	Entries                   []historyEntry
	BaseID, CurrentID, Error  string
	BaseReport, CurrentReport comparisonReport
	Result                    *inventoryComparison
}

func (a *app) compareReports(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	entries, err := a.history.list(ctx)
	if err != nil {
		serverError(w, err)
		return
	}
	page := comparisonPage{Entries: entries}
	query := r.URL.Query()
	if !query.Has("base") && !query.Has("comparado") {
		if len(entries) >= 2 {
			page.BaseID, page.CurrentID = entries[1].ID, entries[0].ID
		}
		renderPage(w, http.StatusOK, "compare.html", page)
		return
	}
	page.BaseID, page.CurrentID = query.Get("base"), query.Get("comparado")
	if page.BaseID == "" || page.CurrentID == "" || page.BaseID == page.CurrentID {
		page.Error = "Selecciona dos informes diferentes."
		renderPage(w, http.StatusUnprocessableEntity, "compare.html", page)
		return
	}
	base, current := comparisonEntries(entries, page.BaseID, page.CurrentID)
	if base.ID == "" || current.ID == "" {
		page.Error = "Alguno de los informes elegidos ya no está disponible en el historial."
		renderPage(w, http.StatusNotFound, "compare.html", page)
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
	page.BaseReport = describeComparisonReport(base, baseInventory)
	page.CurrentReport = describeComparisonReport(current, currentInventory)
	result := compareInventories(baseInventory, currentInventory)
	if query.Get("formato") == "pdf" {
		data, err := comparisonPDF(page.BaseReport, page.CurrentReport, result)
		if err != nil {
			serverError(w, err)
			return
		}
		downloadPDF(w, "comparacion-"+base.ID+"-"+current.ID+".pdf", data)
		return
	}
	page.Result = &result
	renderPage(w, http.StatusOK, "compare.html", page)
}

func comparisonEntries(entries []historyEntry, baseID, currentID string) (base, current historyEntry) {
	for _, entry := range entries {
		switch entry.ID {
		case baseID:
			base = entry
		case currentID:
			current = entry
		}
	}
	return base, current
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
	report := comparisonReport{Entry: entry, Date: inv.startedAt(), Status: inv.sourceStatus()}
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
