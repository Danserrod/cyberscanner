package main

import (
	"bytes"
	"context"
	"io"
	"strconv"
	"time"
)

func (store *historyStore) scanRunsCSV(ctx context.Context, filter scanRunFilter, page int) ([]byte, error) {
	var output bytes.Buffer
	if err := store.writeScanRunsCSV(ctx, &output, filter, page); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func (store *historyStore) writeScanRunsCSV(ctx context.Context, output io.Writer, filter scanRunFilter, page int) error {
	if _, err := io.WriteString(output, "\ufeff"); err != nil {
		return err
	}
	writer := newSpreadsheetRecordWriter(output, []string{
		"ejecucion_id", "direccion", "nombre_dns", "estado", "perfil", "inicio_utc", "fin_utc",
		"duracion_ms", "informe_id", "tiene_xml_parcial", "bytes_evidencias",
	})
	_, err := store.visitScanRuns(ctx, filter, page, func(job scanJob) error {
		item := job.listItem()
		end, duration := "", ""
		if item.DurationMillis != nil {
			end = item.FinishedAt.Format(time.RFC3339Nano)
			duration = strconv.FormatInt(*item.DurationMillis, 10)
		}
		return writeSpreadsheetRecord(writer, []string{
			item.ID, item.Target, item.TargetName, item.State, item.Profile, item.StartedAt.Format(time.RFC3339Nano),
			end, duration, item.ReportID, strconv.FormatBool(item.HasPartialXML), strconv.FormatInt(item.EvidenceBytes, 10),
		})
	})
	if err != nil {
		return err
	}
	writer.Flush()
	return writer.Error()
}
