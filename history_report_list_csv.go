package main

import (
	"bytes"
	"net/http"
	"strconv"
	"time"
)

func (document historyReportListDocument) csv() ([]byte, error) {
	var output bytes.Buffer
	writer := newSpreadsheetCSV(&output, []string{
		"informe_id", "origen", "registrado_utc", "equipos", "puertos_abiertos", "bytes_evidencias",
	})
	for _, report := range document.Reports {
		writeSpreadsheetRecord(writer, []string{
			report.ID, report.Source, report.RecordedAt.Format(time.RFC3339Nano),
			strconv.Itoa(report.Hosts), strconv.Itoa(report.OpenPorts), strconv.FormatInt(report.EvidenceBytes, 10),
		})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func (a *app) downloadReportListCSV(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	filter, err := readHistoryFilter(query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	page := 0
	if pageNumber := query.Get("pagina"); pageNumber != "" {
		page, err = readHistoryPage(pageNumber)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
	}
	document, err := a.history.reportListDocument(r.Context(), filter, page)
	if err != nil {
		serverError(w, err)
		return
	}
	data, err := document.csv()
	if err != nil {
		serverError(w, err)
		return
	}
	downloadAttachment(w, "historial-informes.csv", "text/csv; charset=utf-8", data)
}
