package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"time"
)

type historyCLIOptions struct {
	List, ListCSV                    bool
	Query, From, To, Ports           string
	Page                             string
	BySize                           bool
	Base, Current                    string
	Address                          string
	ReportPDF, ReportJSON, ReportCSV string
	ReportXML, ReportHTML            string
	ComparePDF, CompareCSV           bool
	OutputPath                       string
}

type historyReportListItem struct {
	ID            string    `json:"id"`
	Source        string    `json:"source"`
	RecordedAt    time.Time `json:"recorded_at"`
	Hosts         int       `json:"hosts"`
	OpenPorts     int       `json:"open_ports"`
	EvidenceBytes int64     `json:"evidence_bytes"`
}

func (options historyCLIOptions) requested() bool {
	return options.List || options.ListCSV || options.hasListFilters() || options.ReportPDF != "" || options.ReportJSON != "" ||
		options.ReportCSV != "" || options.ReportXML != "" || options.ReportHTML != "" || options.OutputPath != "" || options.comparisonRequested()
}

func (options historyCLIOptions) hasListFilters() bool {
	return options.Query != "" || options.From != "" || options.To != "" || options.Ports != "" || options.BySize || options.Page != ""
}

func (options historyCLIOptions) comparisonRequested() bool {
	return options.Base != "" || options.Current != "" || options.Address != "" || options.ComparePDF || options.CompareCSV
}

func inventoryExport(encode func(storedEvidence) ([]byte, error)) func(*historyStore, context.Context, string) ([]byte, error) {
	return func(store *historyStore, ctx context.Context, id string) ([]byte, error) {
		evidence, err := store.evidence(ctx, id, false)
		if err != nil {
			return nil, err
		}
		return encode(evidence)
	}
}

func (options historyCLIOptions) write(ctx context.Context, output io.Writer, directory string) error {
	var exportID, exportFlag string
	var export func(*historyStore, context.Context, string) ([]byte, error)
	for _, format := range []struct {
		id, flag string
		read     func(*historyStore, context.Context, string) ([]byte, error)
	}{
		{options.ReportPDF, "-report-pdf", inventoryExport(storedEvidence.reportPDF)},
		{options.ReportJSON, "-report-json", inventoryExport(storedEvidence.reportJSON)},
		{options.ReportCSV, "-report-csv", inventoryExport(storedEvidence.reportCSV)},
		{options.ReportXML, "-report-xml", (*historyStore).original},
		{options.ReportHTML, "-report-html", (*historyStore).report},
	} {
		if format.id == "" {
			continue
		}
		if exportID != "" {
			return fmt.Errorf("Usa %s y %s en comandos separados.", exportFlag, format.flag)
		}
		exportID, exportFlag, export = format.id, format.flag, format.read
	}
	if options.List && (options.comparisonRequested() || exportID != "") ||
		exportID != "" && options.comparisonRequested() {
		return errors.New("Usa el listado, la comparación y la exportación de un informe en comandos separados.")
	}
	if !options.List && options.hasListFilters() {
		return errors.New("Usa los filtros de informes junto con -list-reports.")
	}
	if options.ListCSV && !options.List {
		return errors.New("Usa -report-list-csv junto con -list-reports.")
	}
	if options.ComparePDF && options.CompareCSV {
		return errors.New("Usa -compare-pdf y -compare-csv en comandos separados.")
	}
	if options.OutputPath != "" && exportID == "" && !options.comparisonRequested() && !options.List {
		return errors.New("Usa -report-out para exportar un informe, una comparación o la lista de informes.")
	}
	if options.comparisonRequested() && (options.Base == "" || options.Current == "" || options.Base == options.Current) {
		return errors.New("Indica dos informes diferentes con -compare-base y -compare-with.")
	}
	target, err := readComparisonTarget(options.Address)
	if err != nil {
		return err
	}
	store, err := openHistoryReadOnly(ctx, directory)
	if err != nil {
		return err
	}
	defer store.db.Close()

	if options.List {
		return options.writeReportList(ctx, output, store)
	}

	if exportID != "" {
		var err error
		if options.ReportHTML != "" && options.OutputPath != "" {
			err = writeNewExportFile(ctx, options.OutputPath, func(destination io.Writer) error {
				return store.writeReportHTML(ctx, destination, exportID)
			})
		} else {
			var data []byte
			data, err = export(store, ctx, exportID)
			if err == nil {
				err = writeCLIExport(ctx, output, options.OutputPath, data)
			}
		}
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("El informe elegido ya no está disponible en el historial.")
		}
		return err
	}

	comparison, err := store.compareStoredReports(ctx, options.Base, options.Current, target)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("Alguno de los informes elegidos ya no está disponible en el historial.")
	}
	if err != nil {
		return err
	}
	if options.ComparePDF || options.CompareCSV {
		exportComparison := comparisonPDF
		if options.CompareCSV {
			exportComparison = comparisonCSV
		}
		data, err := exportComparison(comparison.Base, comparison.Current, comparison.Result, target)
		if err != nil {
			return err
		}
		return writeCLIExport(ctx, output, options.OutputPath, data)
	}
	data, err := comparisonJSON(comparison.Base, comparison.Current, comparison.Result, target)
	if err != nil {
		return err
	}
	return writeCLIExport(ctx, output, options.OutputPath, append(data, '\n'))
}

type reportListPagination struct {
	Total   int `json:"total"`
	Matched int `json:"matched"`
	Page    int `json:"page"`
	Pages   int `json:"pages"`
}

type historyReportListDocument struct {
	SchemaVersion int                     `json:"schema_version"`
	Reports       []historyReportListItem `json:"reports"`
	Pagination    *reportListPagination   `json:"pagination,omitempty"`
}

const reportListSchemaVersion = 1

func (options historyCLIOptions) writeReportList(ctx context.Context, output io.Writer, store *historyStore) error {
	query := url.Values{"q": {options.Query}, "desde": {options.From}, "hasta": {options.To}, "puertos": {options.Ports}}
	if options.BySize {
		query.Set("orden", "tamano")
	}
	filter, err := readHistoryFilter(query)
	if err != nil {
		return err
	}
	page := 0
	if options.Page != "" {
		page, err = readHistoryPage(options.Page)
		if err != nil {
			return err
		}
	}
	if options.OutputPath != "" {
		write := store.writeReportListJSON
		if options.ListCSV {
			write = store.writeReportListCSV
		}
		return writeNewExportFile(ctx, options.OutputPath, func(destination io.Writer) error {
			buffer := bufio.NewWriterSize(destination, 64*1024)
			if err := write(ctx, buffer, filter, page); err != nil {
				return err
			}
			return buffer.Flush()
		})
	}
	if options.ListCSV {
		data, err := store.reportListCSV(ctx, filter, page)
		if err != nil {
			return err
		}
		return writeCLIExport(ctx, output, "", data)
	}
	document, err := store.reportListDocument(ctx, filter, page)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(document)
}

func (store *historyStore) reportListDocument(ctx context.Context, filter historyFilter, page int) (historyReportListDocument, error) {
	document := historyReportListDocument{SchemaVersion: reportListSchemaVersion, Reports: []historyReportListItem{}}
	pagination, err := store.visitReportList(ctx, filter, page, func(item historyReportListItem) error {
		document.Reports = append(document.Reports, item)
		return nil
	})
	document.Pagination = pagination
	return document, err
}

func (store *historyStore) writeReportListJSON(ctx context.Context, output io.Writer, filter historyFilter, page int) error {
	if _, err := fmt.Fprintf(output, `{"schema_version":%d,"reports":[`, reportListSchemaVersion); err != nil {
		return err
	}
	const batchSize = 128
	batch := make([]historyReportListItem, 0, batchSize)
	separator := ""
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		data, err := json.Marshal(batch)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(output, separator); err != nil {
			return err
		}
		separator = ","
		// El documento ya contiene el corchete de apertura de la lista completa.
		_, err = output.Write(data[1 : len(data)-1])
		batch = batch[:0]
		return err
	}
	pagination, err := store.visitReportList(ctx, filter, page, func(item historyReportListItem) error {
		batch = append(batch, item)
		if len(batch) == batchSize {
			return flush()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	if pagination == nil {
		_, err := io.WriteString(output, "]}\n")
		return err
	}
	metadata, err := json.Marshal(pagination)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(output, `],"pagination":%s}`+"\n", metadata)
	return err
}

func (store *historyStore) visitReportList(ctx context.Context, filter historyFilter, page int, visit func(historyReportListItem) error) (*reportListPagination, error) {
	if page > 0 {
		results, err := store.reportPage(ctx, filter, page)
		if err != nil {
			return nil, err
		}
		for _, entry := range results.Entries {
			if err := visit(historyReportListItem{
				ID: entry.ID, Source: entry.Source, RecordedAt: entry.ImportedAt.UTC(),
				Hosts: entry.Hosts, OpenPorts: entry.OpenPorts, EvidenceBytes: entry.EvidenceBytes,
			}); err != nil {
				return nil, err
			}
		}
		return &reportListPagination{
			Total: results.Total, Matched: results.Matched, Page: results.Page, Pages: results.Pages,
		}, nil
	}
	where, args := filter.sqlConditions()
	const selectSummary = "SELECT id, source, imported_at, hosts, open_ports, " + historyEvidenceSize + " FROM imports"
	rows, err := store.db.QueryContext(ctx, selectSummary+where+filter.order(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var item historyReportListItem
	var recordedAt int64
	for rows.Next() {
		if err := rows.Scan(&item.ID, &item.Source, &recordedAt, &item.Hosts, &item.OpenPorts, &item.EvidenceBytes); err != nil {
			return nil, err
		}
		item.RecordedAt = time.UnixMilli(recordedAt).UTC()
		if err := visit(item); err != nil {
			return nil, err
		}
	}
	return nil, rows.Err()
}
