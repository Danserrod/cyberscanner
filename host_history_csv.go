package main

import (
	"bytes"
	"net/http"
	"strconv"
	"time"
)

func (page hostHistoryPage) csv() ([]byte, error) {
	var output bytes.Buffer
	writer := newSpreadsheetCSV(&output, []string{
		"consulta", "pagina", "informes_ilegibles", "tipo_fila", "direccion", "informe_id", "origen",
		"fecha_referencia_utc", "tipo_fecha", "informe_anterior_id", "equipos", "puertos_individuales",
	})
	base := []string{page.Target, strconv.Itoa(page.Page), strconv.Itoa(page.Unreadable)}
	for _, address := range page.Addresses {
		writeSpreadsheetRecord(writer, append(base, "direccion", address.String(), "", "", "", "", "", "", ""))
	}
	for _, report := range page.Reports {
		ports := 0
		for _, machine := range report.Hosts {
			ports += len(machine.Ports)
		}
		writeSpreadsheetRecord(writer, append(base, "observacion", page.Target, report.ID, report.Source,
			report.Date.UTC().Format(time.RFC3339Nano), report.referenceKind(), report.PreviousReport,
			strconv.Itoa(len(report.Hosts)), strconv.Itoa(ports)))
	}
	if len(page.Addresses)+len(page.Reports) == 0 {
		writeSpreadsheetRecord(writer, append(base, "consulta_sin_resultados", "", "", "", "", "", "", "", ""))
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func sendHostHistoryCSV(w http.ResponseWriter, page hostHistoryPage) {
	data, err := page.csv()
	if err != nil {
		serverError(w, err)
		return
	}
	downloadAttachment(w, "seguimiento-equipo.csv", "text/csv; charset=utf-8", data)
}
