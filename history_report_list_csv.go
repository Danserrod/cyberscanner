package main

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"time"
)

func (store *historyStore) reportListCSV(ctx context.Context, filter historyFilter, page int) ([]byte, error) {
	var output bytes.Buffer
	writer := newSpreadsheetCSV(&output, []string{
		"informe_id", "origen", "registrado_utc", "equipos", "puertos_abiertos", "bytes_evidencias",
	})
	_, err := store.visitReportList(ctx, filter, page, func(report historyReportListItem) {
		writeSpreadsheetRecord(writer, []string{
			report.ID, report.Source, report.RecordedAt.Format(time.RFC3339Nano),
			strconv.Itoa(report.Hosts), strconv.Itoa(report.OpenPorts), strconv.FormatInt(report.EvidenceBytes, 10),
		})
	})
	if err != nil {
		return nil, err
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
	data, err := a.history.reportListCSV(r.Context(), filter, page)
	if err != nil {
		serverError(w, err)
		return
	}
	downloadAttachment(w, "historial-informes.csv", "text/csv; charset=utf-8", data)
}
