package main

import (
	"bytes"
	"strconv"
)

func (audit historyEvidenceAudit) csv() ([]byte, error) {
	var output bytes.Buffer
	writer := newSpreadsheetCSV(&output, []string{
		"tipo_fila", "esquema_historial", "registro_id", "evidencia", "resultado", "cantidad",
	})
	schema := strconv.Itoa(audit.HistorySchema)
	evidence := audit.Evidence
	counts := []struct {
		result string
		count  int
	}{
		{"verified", evidence.Verified},
		{"unrecorded", evidence.Unrecorded},
		{"changed", evidence.Changed},
		{"missing", evidence.Missing},
		{"omitted_issues", evidence.Omitted},
	}
	for _, entry := range counts {
		writeSpreadsheetRecord(writer, []string{"resumen", schema, "", "", entry.result, strconv.Itoa(entry.count)})
	}
	for _, issue := range evidence.Issues {
		writeSpreadsheetRecord(writer, []string{"discrepancia", schema, issue.ID, issue.Kind, issue.Problem, "1"})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
