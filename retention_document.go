package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type retentionDocumentSummary struct {
	AgeDays    int                  `json:"age_days"`
	Cutoff     time.Time            `json:"cutoff_utc"`
	Order      string               `json:"order"`
	ArchiveKey string               `json:"archive_key,omitempty"`
	Excluded   []string             `json:"excluded_ids,omitempty"`
	Totals     retentionTotals      `json:"totals"`
	Comparison *retentionComparison `json:"comparison,omitempty"`
}

func (store *historyStore) writeRetentionDocument(ctx context.Context, destination io.Writer, selection retentionSelection, csv bool) error {
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := selection.checkExclusions(ctx, tx, ""); err != nil {
		return err
	}
	before, excluded := selection.Cutoff.UnixMilli(), selection.exclusionsJSON()
	totals, archiveKey, err := summarizeRetentionCandidates(ctx, tx, before, excluded)
	if err != nil {
		return err
	}
	comparison, err := readRetentionComparison(ctx, tx, selection)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, retentionList(selection.BySize), before, excluded, -1, 0)
	if err != nil {
		return err
	}
	defer rows.Close()

	order := "date"
	if selection.BySize {
		order = "size"
	}
	summary := retentionDocumentSummary{
		AgeDays: selection.Days, Cutoff: selection.Cutoff, Order: order, ArchiveKey: archiveKey,
		Totals: totals, Comparison: comparison, Excluded: selection.Excluded,
	}
	write := writeRetentionJSON
	if csv {
		write = writeRetentionCSV
	}
	if err := write(destination, summary, rows); err != nil {
		return err
	}
	return tx.Commit()
}

func writeRetentionJSON(destination io.Writer, summary retentionDocumentSummary, rows *sql.Rows) error {
	buffer := bufio.NewWriter(destination)
	encoder := json.NewEncoder(buffer)
	if _, err := buffer.WriteString(`{"schema_version":1,"preview":`); err != nil {
		return err
	}
	if err := encoder.Encode(summary); err != nil {
		return err
	}
	if _, err := buffer.WriteString(`,"entries":[`); err != nil {
		return err
	}
	separator := ""
	for rows.Next() {
		entry, err := readRetentionEntry(rows)
		if err != nil {
			return err
		}
		if _, err := buffer.WriteString(separator); err != nil {
			return err
		}
		if err := encoder.Encode(entry); err != nil {
			return err
		}
		separator = ","
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := buffer.WriteString("]}\n"); err != nil {
		return err
	}
	return buffer.Flush()
}

func (a *app) downloadRetentionPreview(w http.ResponseWriter, r *http.Request) {
	selection, err := readRetentionSelection(r.URL.Query(), time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}

	extendBackupTransfer(w, false)
	csv := strings.HasSuffix(r.URL.Path, ".csv")
	extension, contentType := ".json", "application/json; charset=utf-8"
	if csv {
		extension, contentType = ".csv", "text/csv; charset=utf-8"
	}
	file, err := os.CreateTemp("", "cyberscanner-caducidad-*"+extension)
	if err != nil {
		retentionDownloadError(w, err)
		return
	}
	defer func() {
		file.Close()
		if err := removeBackupFile(file.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("CyberScanner: retirar la exportación temporal de caducidad: %v", err)
		}
	}()
	if err := a.history.writeRetentionDocument(r.Context(), file, selection, csv); err != nil {
		retentionDownloadError(w, err)
		return
	}
	length, err := file.Seek(0, io.SeekCurrent)
	if err != nil {
		serverError(w, err)
		return
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		serverError(w, err)
		return
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="CyberScanner-caducidad-`+selection.Cutoff.Format(time.DateOnly)+extension+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
	if _, err := io.Copy(w, file); err != nil && r.Context().Err() == nil {
		log.Printf("CyberScanner: enviar la exportación de caducidad: %v", err)
	}
}

func retentionDownloadError(w http.ResponseWriter, err error) {
	if errors.Is(err, errRetentionUnknownExclusion) {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if !historyStorageFull(err) {
		serverError(w, err)
		return
	}
	log.Printf("CyberScanner: guardar la exportación temporal de caducidad: %v", err)
	http.Error(w, "No hay espacio suficiente en el volumen de la carpeta temporal para preparar la exportación.", http.StatusInsufficientStorage)
}
