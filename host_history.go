package main

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const hostHistoryLimit = 20

type hostHistoryReport struct {
	ID, Source, PreviousComparison string
	Date                           time.Time
	ByImport                       bool
	Hosts                          []host
}

func (report hostHistoryReport) DateLabel() string {
	return report.Date.Format(dateLayout)
}

type hostHistoryPage struct {
	Target, Error    string
	ByName           bool
	Addresses        []netip.Addr
	Reports          []hostHistoryReport
	Changes          []portDifference
	Previous, Next   int
	Page, Unreadable int
}

func (a *app) viewHostHistory(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	page := hostHistoryPage{Target: strings.TrimSpace(query.Get("q")), Page: 1}
	if !query.Has("q") {
		page.Target = strings.TrimSpace(query.Get("ip"))
	}
	if page.Target == "" {
		renderPage(w, http.StatusOK, "host-history.html", page)
		return
	}
	ip, err := netip.ParseAddr(page.Target)
	if err != nil && query.Has("q") && validHistoryHostname(page.Target) {
		page.ByName = true
		page.Addresses, page.Unreadable, err = a.history.addressesByHostname(r.Context(), page.Target)
		if err != nil {
			serverError(w, err)
			return
		}
		renderPage(w, http.StatusOK, "host-history.html", page)
		return
	}
	if err != nil || ip.Zone() != "" {
		page.Error = "Introduce una dirección IPv4 o IPv6 válida, o el nombre exacto de un equipo."
		renderPage(w, http.StatusUnprocessableEntity, "host-history.html", page)
		return
	}
	ip = ip.Unmap()
	page.Target = ip.String()
	if value := query.Get("pagina"); value != "" {
		number, err := strconv.ParseInt(value, 10, 32)
		if err != nil || number < 1 {
			page.Error = "Elige un número de página válido."
			renderPage(w, http.StatusUnprocessableEntity, "host-history.html", page)
			return
		}
		page.Page = int(number)
	}
	if page.Page > 1 {
		page.Previous = page.Page - 1
	}
	rows, err := a.history.db.QueryContext(r.Context(), `SELECT id, source, imported_at, original_xml, greeting_services, xml_sha256 FROM imports
		WHERE instr(host_search, ?) > 0 ORDER BY coalesce(observed_at, imported_at) DESC, imported_at DESC, rowid DESC LIMIT ? OFFSET ?`,
		"\n"+page.Target+"\n", hostHistoryLimit+1, int64(page.Page-1)*hostHistoryLimit)
	if err != nil {
		serverError(w, err)
		return
	}
	defer rows.Close()
	for index := 0; rows.Next(); index++ {
		if index == hostHistoryLimit {
			page.Next = page.Page + 1
			break
		}
		var report hostHistoryReport
		var recordedAt int64
		var xml, greetingData []byte
		var hash string
		if err := rows.Scan(&report.ID, &report.Source, &recordedAt, &xml, &greetingData, &hash); err != nil {
			serverError(w, err)
			return
		}
		inv, err := verifiedReportInventory(xml, greetingData, hash)
		if err != nil {
			page.Unreadable++
			continue
		}
		report.Hosts = hostsAtAddress(inv, ip)
		if len(report.Hosts) == 0 {
			continue
		}
		report.Date = inv.startTime()
		if report.Date.IsZero() {
			report.Date, report.ByImport = time.UnixMilli(recordedAt).UTC(), true
		}
		page.Reports = append(page.Reports, report)
	}
	if err := rows.Err(); err != nil {
		serverError(w, err)
		return
	}
	rows.Close()
	for index := 1; index < len(page.Reports); index++ {
		newer, older := &page.Reports[index-1], page.Reports[index]
		newer.PreviousComparison = comparisonLink(older.ID, newer.ID, ip)
	}
	if page.Page == 1 && len(page.Reports) >= 2 {
		base, current := page.Reports[1], page.Reports[0]
		page.Changes = compareInventories(inventory{Hosts: base.Hosts}, inventory{Hosts: current.Hosts}).Differences
	}
	renderPage(w, http.StatusOK, "host-history.html", page)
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

func (store *historyStore) addressesByHostname(ctx context.Context, name string) ([]netip.Addr, int, error) {
	name = historyHostname(name)
	rows, err := store.db.QueryContext(ctx, `SELECT original_xml, xml_sha256 FROM imports
		WHERE instr(host_search, ?) > 0 OR instr(host_search, ?) > 0`, "\n"+name+"\n", "\n"+name+".\n")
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
