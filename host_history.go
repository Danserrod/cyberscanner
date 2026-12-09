package main

import (
	"cmp"
	"context"
	"database/sql"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const hostHistoryLimit = 20

type hostHistoryReport struct {
	ID, Source, PreviousComparison string
	PreviousReport                 string
	Date                           time.Time
	ByImport                       bool
	Hosts                          []host
	HostCount, PortCount           int
}

func (report hostHistoryReport) DateLabel() string {
	return report.Date.Format(dateLayout)
}

type hostHistoryPage struct {
	Target, Error    string
	Dates            hostHistoryDates
	ByName           bool
	Addresses        []netip.Addr
	Reports          []hostHistoryReport
	Changes          []portDifference
	Previous, Next   int
	Page, Unreadable int
}

type hostHistoryDates struct {
	From, To            string
	start, endExclusive time.Time
}

type hostHistoryRequest struct {
	Target, Page   string
	AllowName, All bool
	Dates          hostHistoryDates
}

func readHostHistoryDates(from, to string) (hostHistoryDates, error) {
	start, end, err := parseHistoryDates(from, to)
	return hostHistoryDates{From: from, To: to, start: start, endExclusive: end}, err
}

func (dates hostHistoryDates) sqlConditions() (string, []any) {
	var where string
	var args []any
	if !dates.start.IsZero() {
		where += " AND coalesce(observed_at, imported_at) >= ?"
		args = append(args, dates.start.UnixMilli())
	}
	if !dates.endExclusive.IsZero() {
		where += " AND coalesce(observed_at, imported_at) < ?"
		args = append(args, dates.endExclusive.UnixMilli())
	}
	return where, args
}

func (a *app) viewHostHistory(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	target := query.Get("q")
	if !query.Has("q") {
		target = query.Get("ip")
	}
	dates, err := readHostHistoryDates(query.Get("desde"), query.Get("hasta"))
	if err != nil {
		page := hostHistoryPage{Target: target, Dates: dates, Error: err.Error()}
		renderPage(w, http.StatusUnprocessableEntity, "host-history.html", page)
		return
	}
	format := query.Get("formato")
	all := format == "csv" && query.Get("todo") == "1"
	if all {
		extendBackupTransfer(w, false)
	}
	page, err := a.history.hostHistory(r.Context(), hostHistoryRequest{
		Target: target, Page: query.Get("pagina"), AllowName: query.Has("q"),
		All: all, Dates: dates,
	})
	if err != nil {
		serverError(w, err)
		return
	}
	switch {
	case page.Error != "":
		renderPage(w, http.StatusUnprocessableEntity, "host-history.html", page)
	case page.Target != "" && format == "json":
		sendHostHistoryJSON(w, page)
	case page.Target != "" && format == "csv":
		sendHostHistoryCSV(w, page)
	default:
		renderPage(w, http.StatusOK, "host-history.html", page)
	}
}

func (store *historyStore) hostHistory(ctx context.Context, request hostHistoryRequest) (hostHistoryPage, error) {
	page := hostHistoryPage{Target: strings.TrimSpace(request.Target), Page: 1, Dates: request.Dates}
	if page.Target == "" {
		return page, nil
	}
	if request.All && request.Page != "" {
		page.Error = "Elige todas las observaciones o una sola página."
		return page, nil
	}
	ip, err := netip.ParseAddr(page.Target)
	if err != nil && request.AllowName && validHistoryHostname(page.Target) {
		page.ByName = true
		page.Addresses, page.Unreadable, err = store.addressesByHostname(ctx, page.Target, request.Dates)
		return page, err
	}
	if err != nil || ip.Zone() != "" {
		page.Error = "Introduce una dirección IPv4 o IPv6 válida, o el nombre exacto de un equipo."
		return page, nil
	}
	ip = ip.Unmap()
	page.Target = ip.String()
	page.Page, err = readHistoryPage(request.Page)
	if err != nil {
		page.Error = err.Error()
		return page, nil
	}
	limit, offset := 2*hostHistoryLimit, int64(page.Page-1)*hostHistoryLimit
	if request.All {
		page.Page, limit = 0, -1
	} else if page.Page > 1 {
		page.Previous = page.Page - 1
	}
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return page, err
	}
	defer tx.Rollback()
	where, args := request.Dates.sqlConditions()
	parameters := append([]any{page.Target}, args...)
	rows, err := tx.QueryContext(ctx, `SELECT id, source, imported_at FROM imports
		WHERE id IN (SELECT report_id FROM report_host_terms WHERE term = ?)`+where+`
		ORDER BY coalesce(observed_at, imported_at) DESC, imported_at DESC, rowid DESC LIMIT ? OFFSET ?`,
		append(parameters, limit, offset)...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for index := 0; rows.Next(); index++ {
		lookahead := !request.All && index >= hostHistoryLimit
		if lookahead {
			page.Next = page.Page + 1
		}
		var report hostHistoryReport
		var recordedAt int64
		if err := rows.Scan(&report.ID, &report.Source, &recordedAt); err != nil {
			return page, err
		}
		var xml, greetingData []byte
		var hash string
		if err := tx.QueryRowContext(ctx, `SELECT original_xml, greeting_services, xml_sha256 FROM imports WHERE id = ?`, report.ID).
			Scan(&xml, &greetingData, &hash); err != nil {
			return page, err
		}
		inv, err := verifiedReportInventory(xml, greetingData, hash)
		if err != nil {
			if !lookahead {
				page.Unreadable++
			}
			continue
		}
		hosts := hostsAtAddress(inv, ip)
		if len(hosts) == 0 {
			continue
		}
		if count := len(page.Reports); count > 0 {
			newer := &page.Reports[count-1]
			newer.PreviousReport = report.ID
			if !request.All {
				newer.PreviousComparison = comparisonLink(report.ID, newer.ID, ip)
			}
		}
		if lookahead {
			break
		}
		report.HostCount = len(hosts)
		for _, machine := range hosts {
			report.PortCount += len(machine.Ports)
		}
		if !request.All {
			report.Hosts = hosts
		}
		report.Date = inv.startTime()
		if report.Date.IsZero() {
			report.Date, report.ByImport = time.UnixMilli(recordedAt).UTC(), true
		}
		page.Reports = append(page.Reports, report)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	rows.Close()
	if page.Page == 1 && len(page.Reports) >= 2 {
		base, current := page.Reports[1], page.Reports[0]
		page.Changes = compareInventories(inventory{Hosts: base.Hosts}, inventory{Hosts: current.Hosts}).Differences
	}
	return page, tx.Commit()
}

func historyHostname(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func validHistoryHostname(name string) bool {
	name = historyHostname(name)
	if name == "" || utf8.RuneCountInString(name) > 253 {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != '-' && r != '_' && r != '.'
	}) && strings.ContainsFunc(name, unicode.IsLetter)
}

func (store *historyStore) addressesByHostname(ctx context.Context, name string, dates hostHistoryDates) ([]netip.Addr, int, error) {
	name = historyHostname(name)
	where, args := dates.sqlConditions()
	rows, err := store.db.QueryContext(ctx, `SELECT original_xml, xml_sha256 FROM imports
		WHERE id IN (SELECT report_id FROM report_host_terms WHERE term IN (?, ?))`+where,
		append([]any{name, name + "."}, args...)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	addresses := make(map[netip.Addr]struct{})
	unreadable := 0
	for rows.Next() {
		var xml []byte
		var hash string
		if err := rows.Scan(&xml, &hash); err != nil {
			return nil, 0, err
		}
		inv, err := verifiedReportInventory(xml, nil, hash)
		if err != nil {
			unreadable++
			continue
		}
		for _, record := range inv.Hosts {
			if !slices.ContainsFunc(record.Names, func(candidate hostname) bool {
				return historyHostname(candidate.Name) == name
			}) {
				continue
			}
			for _, address := range record.Addresses {
				if ip, err := netip.ParseAddr(address.Value); err == nil && ip.Zone() == "" {
					addresses[ip.Unmap()] = struct{}{}
				}
			}
		}
	}
	result := make([]netip.Addr, 0, len(addresses))
	for ip := range addresses {
		result = append(result, ip)
	}
	slices.SortFunc(result, netip.Addr.Compare)
	return result, unreadable, rows.Err()
}

func hostsAtAddress(inv inventory, ip netip.Addr) []host {
	var result []host
	for _, record := range inv.Hosts {
		for _, a := range record.Addresses {
			parsed, err := netip.ParseAddr(a.Value)
			if err != nil || parsed.Unmap() != ip {
				continue
			}
			// La comparación debe usar la IP consultada aunque el equipo tenga otras.
			a.Type = "ipv4"
			if ip.Is6() {
				a.Type = "ipv6"
			}
			record.Addresses = []address{a}
			slices.SortFunc(record.Ports, func(a, b portObservation) int {
				return cmp.Or(cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Number, b.Number))
			})
			result = append(result, record)
			break
		}
	}
	return result
}
