package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type hostObservationDocument struct {
	ReportID       string    `json:"report_id"`
	Source         string    `json:"source"`
	ReferenceAt    time.Time `json:"reference_at"`
	ReferenceKind  string    `json:"reference_kind"`
	PreviousReport string    `json:"previous_report_id,omitempty"`
	Hosts          []host    `json:"hosts"`
}

type hostHistoryDocument struct {
	SchemaVersion int                        `json:"schema_version"`
	Target        string                     `json:"target"`
	Lookup        string                     `json:"lookup"`
	Page          int                        `json:"page"`
	From          string                     `json:"from_date_utc,omitempty"`
	To            string                     `json:"to_date_utc,omitempty"`
	Previous      int                        `json:"previous_page,omitempty"`
	Next          int                        `json:"next_page,omitempty"`
	Unreadable    int                        `json:"unreadable_reports"`
	Addresses     []netip.Addr               `json:"addresses"`
	Observations  []hostObservationDocument  `json:"observations"`
	Changes       []comparisonDocumentChange `json:"changes"`
}

func (page hostHistoryPage) document() hostHistoryDocument {
	doc := hostHistoryDocument{
		SchemaVersion: 1, Target: page.Target, Lookup: "address", Page: page.Page, Previous: page.Previous, Next: page.Next,
		From: page.Dates.From, To: page.Dates.To,
		Unreadable: page.Unreadable, Addresses: append([]netip.Addr{}, page.Addresses...),
		Observations: make([]hostObservationDocument, 0, len(page.Reports)), Changes: comparisonChangesJSON(page.Changes),
	}
	if page.ByName {
		doc.Lookup = "hostname"
	}
	for _, report := range page.Reports {
		doc.Observations = append(doc.Observations, hostObservationDocument{
			ReportID: report.ID, Source: report.Source, ReferenceAt: report.Date.UTC(), ReferenceKind: report.referenceKind(),
			PreviousReport: report.PreviousReport, Hosts: report.Hosts,
		})
	}
	return doc
}

func (report hostHistoryReport) referenceKind() string {
	if report.ByImport {
		return "recorded_at"
	}
	return "scan_started_at"
}

func (page hostHistoryPage) DownloadURL(format string, all bool) string {
	number := page.Page
	if all {
		number = 0
	}
	query := page.Dates.query(number)
	query.Set("q", page.Target)
	query.Set("formato", format)
	if all {
		query.Set("todo", "1")
	}
	return "/historial/equipo?" + query.Encode()
}

func (page hostHistoryPage) PageURL(number int) string {
	query := page.Dates.query(number)
	query.Set("ip", page.Target)
	return "/historial/equipo?" + query.Encode()
}

func (page hostHistoryPage) AddressURL(address netip.Addr) string {
	query := page.Dates.query(1)
	query.Set("ip", address.String())
	return "/historial/equipo?" + query.Encode()
}

func (dates hostHistoryDates) query(page int) url.Values {
	query := make(url.Values)
	if dates.From != "" {
		query.Set("desde", dates.From)
	}
	if dates.To != "" {
		query.Set("hasta", dates.To)
	}
	if page > 1 {
		query.Set("pagina", strconv.Itoa(page))
	}
	return query
}

func sendHostHistoryJSON(w http.ResponseWriter, page hostHistoryPage) {
	data, err := json.Marshal(page.document())
	if err != nil {
		serverError(w, err)
		return
	}
	downloadJSON(w, "seguimiento-equipo.json", append(data, '\n'))
}

type hostHistoryCLIOptions struct {
	Target, Page, From, To string
	CSV, All               bool
}

func (options *hostHistoryCLIOptions) register(flags *flag.FlagSet) {
	flags.StringVar(&options.Target, "host-history", "", "consultar el seguimiento por IP o nombre exacto en JSON")
	flags.StringVar(&options.Page, "host-page", "", "número de página al consultar una IP con -host-history")
	flags.StringVar(&options.From, "host-from", "", "filtrar -host-history desde la fecha de observación UTC (AAAA-MM-DD)")
	flags.StringVar(&options.To, "host-to", "", "filtrar -host-history hasta la fecha de observación UTC (AAAA-MM-DD)")
	flags.BoolVar(&options.CSV, "host-csv", false, "exportar el resultado de -host-history en CSV")
	flags.BoolVar(&options.All, "host-all", false, "incluir todas las observaciones de una IP con -host-csv")
}

func (options hostHistoryCLIOptions) requested() bool {
	return options.Target != "" || options.Page != "" || options.From != "" || options.To != "" || options.CSV || options.All
}

func (options hostHistoryCLIOptions) write(ctx context.Context, output io.Writer, directory string) error {
	if strings.TrimSpace(options.Target) == "" {
		return errors.New("Indica una IP o el nombre exacto con -host-history.")
	}
	if options.All && !options.CSV {
		return errors.New("Usa -host-all junto con -host-csv.")
	}
	dates, err := readHostHistoryDates(options.From, options.To)
	if err != nil {
		return err
	}
	history, err := openHistoryReadOnly(ctx, directory)
	if err != nil {
		return err
	}
	defer history.db.Close()
	page, err := history.hostHistory(ctx, hostHistoryRequest{
		Target: options.Target, Page: options.Page, AllowName: true, All: options.All, Dates: dates,
	})
	if err != nil {
		return err
	}
	if page.Error != "" {
		return errors.New(page.Error)
	}
	if options.CSV {
		data, err := page.csv()
		if err != nil {
			return err
		}
		_, err = output.Write(data)
		return err
	}
	return json.NewEncoder(output).Encode(page.document())
}
