package main

import (
	"bytes"
	"time"
)

func retentionHoldsCSV(entries []retentionHold) ([]byte, error) {
	var output bytes.Buffer
	writer := newSpreadsheetCSV(&output, []string{"registro_id", "tipo", "nombre", "protegido_utc", "motivo"})
	for _, entry := range entries {
		writeSpreadsheetRecord(writer, []string{
			entry.ID, entry.Kind, entry.Name, entry.ProtectedAt.Format(time.RFC3339Nano), entry.Reason,
		})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
