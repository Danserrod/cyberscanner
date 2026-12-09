package main

import (
	"database/sql"
	"io"
	"strconv"
	"time"
)

func writeRetentionCSV(destination io.Writer, summary retentionDocumentSummary, rows *sql.Rows) error {
	if _, err := io.WriteString(destination, "\ufeff"); err != nil {
		return err
	}
	writer := newSpreadsheetRecordWriter(destination, []string{
		"tipo_fila", "plazo_dias", "corte_utc", "orden", "clave_seleccion", "tipo_registro", "registro_id", "nombre",
		"fecha_referencia_utc", "informes", "ejecuciones", "bytes_informes", "bytes_xml_parcial", "bytes_diagnosticos", "bytes_evidencias",
	})
	if err := writeSpreadsheetRecord(writer, retentionCSVSummary("resumen", summary.AgeDays, summary.Cutoff,
		summary.Order, summary.ArchiveKey, summary.Totals)); err != nil {
		return err
	}
	if comparison := summary.Comparison; comparison != nil {
		if err := writeSpreadsheetRecord(writer, retentionCSVSummary("comparacion", comparison.AgeDays,
			comparison.Cutoff, "", "", comparison.Totals)); err != nil {
			return err
		}
	}
	for _, id := range summary.Excluded {
		if err := writeSpreadsheetRecord(writer, []string{"exclusion", "", "", "", "", "", id, "", "", "", "", "", "", "", ""}); err != nil {
			return err
		}
	}
	for rows.Next() {
		entry, err := readRetentionEntry(rows)
		if err != nil {
			return err
		}
		kind := "ejecucion"
		if entry.IsReport {
			kind = "informe"
		}
		if err := writeSpreadsheetRecord(writer, []string{
			"registro", "", "", "", "", kind, entry.ID, entry.Name, entry.ReferenceAt.Format(time.RFC3339Nano),
			"", "", "", "", "", strconv.FormatInt(entry.EvidenceBytes, 10),
		}); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	writer.Flush()
	return writer.Error()
}

func retentionCSVSummary(kind string, days int, cutoff time.Time, order, key string, totals retentionTotals) []string {
	return []string{kind, strconv.Itoa(days), cutoff.Format(time.RFC3339Nano), order, key, "", "", "", "",
		strconv.Itoa(totals.Reports), strconv.Itoa(totals.Runs), strconv.FormatInt(totals.ReportBytes, 10),
		strconv.FormatInt(totals.PartialBytes, 10), strconv.FormatInt(totals.DiagnosticBytes, 10), strconv.FormatInt(totals.EvidenceBytes(), 10)}
}
