package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	defaultRetentionDays   = 90
	maxRetentionDays       = 36500
	maxRetentionExclusions = 20
	retentionPerPage       = 25
)

func (store *historyStore) suggestedRetentionDays(ctx context.Context) (int, error) {
	var days int
	err := store.db.QueryRowContext(ctx, "SELECT retention_days FROM scan_settings WHERE id = 1").Scan(&days)
	return days, err
}

func (store *historyStore) saveSuggestedRetentionDays(ctx context.Context, days int) error {
	var id int
	return store.db.QueryRowContext(ctx, "UPDATE scan_settings SET retention_days = ? WHERE id = 1 RETURNING id", days).Scan(&id)
}

type retentionPage struct {
	Days, CompareDays, Exclude, Error string
	Removed, HoldSaved                bool
	MaxDays                           int
	Preview                           *retentionPreview
}

type retentionPreview struct {
	retentionTotals
	Cutoff                                string
	Page, Pages                           int
	Entries                               []retentionEntry
	Protected                             []retentionProtection
	Previous, Next, Download, DownloadCSV string
	SortLink, Archive, Review             string
	HoldAction                            string
	ArchiveKey                            string
	BySize                                bool
	Comparison                            *retentionComparison
}

type retentionProtection struct {
	ID, RemoveLink string
}

type retentionSelection struct {
	Days, CompareDays int
	Excluded          []string
	Cutoff            time.Time
	BySize            bool
}

type retentionTotals struct {
	Reports         int   `json:"reports"`
	Runs            int   `json:"scan_runs"`
	ReportBytes     int64 `json:"report_bytes"`
	PartialBytes    int64 `json:"partial_xml_bytes"`
	DiagnosticBytes int64 `json:"diagnostic_bytes"`
}

type retentionComparison struct {
	AgeDays int             `json:"age_days"`
	Cutoff  time.Time       `json:"cutoff_utc"`
	Totals  retentionTotals `json:"totals"`
}

func (comparison retentionComparison) Date() string { return comparison.Cutoff.Format(dateLayout) }

func (preview retentionTotals) EvidenceBytes() int64 {
	return preview.ReportBytes + preview.PartialBytes + preview.DiagnosticBytes
}

func (preview retentionTotals) Size() string        { return formatByteSize(preview.EvidenceBytes()) }
func (preview retentionTotals) ReportSize() string  { return formatByteSize(preview.ReportBytes) }
func (preview retentionTotals) PartialSize() string { return formatByteSize(preview.PartialBytes) }
func (preview retentionTotals) DiagnosticSize() string {
	return formatByteSize(preview.DiagnosticBytes)
}

type retentionEntry struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	ReferenceAt   time.Time `json:"reference_at"`
	IsReport      bool      `json:"is_report"`
	EvidenceBytes int64     `json:"evidence_bytes"`
	ProtectLink   string    `json:"-"`
}

func (entry retentionEntry) Date() string { return entry.ReferenceAt.Format(dateLayout) }

func (entry retentionEntry) Size() string { return formatByteSize(entry.EvidenceBytes) }

// Un informe generado sigue la fecha de finalización de su ejecución.
// Un informe importado usa la fecha en que se guardó en el historial.
var retentionCandidates = retentionCandidatesSQL("")

func retentionCandidatesSQL(prefix string) string {
	return `WITH protected_ids AS (
	SELECT value AS id FROM json_each(?2) WHERE type = 'text'
), protected_reports AS (
	SELECT id FROM protected_ids
	UNION SELECT report_id FROM ` + prefix + `retention_holds WHERE report_id IS NOT NULL
	UNION SELECT report_id FROM ` + prefix + `scan_runs
		WHERE report_id IS NOT NULL AND (id IN (SELECT id FROM protected_ids)
			OR id IN (SELECT run_id FROM ` + prefix + `retention_holds WHERE run_id IS NOT NULL))
), linked_reports AS (
	SELECT report_id, max(CASE WHEN state = 'en curso' OR finished_at IS NULL
		THEN ?1 ELSE finished_at END) AS finished_at
	FROM ` + prefix + `scan_runs WHERE report_id IS NOT NULL GROUP BY report_id
), candidates AS (
	SELECT imports.id, source AS name, coalesce(linked_reports.finished_at, imported_at) AS retained_at,
		1 AS is_report, ` + historyEvidenceSize + ` AS report_bytes, 0 AS partial_bytes, 0 AS diagnostic_bytes,
		xml_sha256 AS xml_hash, coalesce(html_sha256, '') AS html_hash, '' AS partial_hash,
		'' AS linked_report, '' AS run_state, '' AS run_diagnostic
	FROM ` + prefix + `imports LEFT JOIN linked_reports ON linked_reports.report_id = imports.id
	WHERE coalesce(linked_reports.finished_at, imported_at) < ?1
		AND imports.id NOT IN (SELECT id FROM protected_reports)
	UNION ALL
	SELECT id, target, finished_at, 0, 0,
		coalesce(octet_length(partial_xml), 0), coalesce(octet_length(diagnostic), 0),
		'', '', partial_xml_sha256, coalesce(report_id, ''), state, diagnostic
	FROM ` + prefix + `scan_runs WHERE state <> 'en curso' AND finished_at < ?1
		AND id NOT IN (SELECT id FROM protected_ids)
		AND id NOT IN (SELECT run_id FROM ` + prefix + `retention_holds WHERE run_id IS NOT NULL)
		AND (report_id IS NULL OR report_id NOT IN (SELECT id FROM protected_reports))
) `
}

func retentionList(bySize bool) string {
	query := retentionCandidates + `SELECT id, name, retained_at, is_report,
		report_bytes + partial_bytes + diagnostic_bytes AS evidence_bytes FROM candidates ORDER BY `
	if bySize {
		return query + `evidence_bytes DESC, retained_at, is_report, id LIMIT ?3 OFFSET ?4`
	}
	return query + `retained_at, is_report, id LIMIT ?3 OFFSET ?4`
}

func readRetentionTotals(ctx context.Context, tx *sql.Tx, before int64, excluded string) (retentionTotals, error) {
	query := retentionCandidates + `SELECT count(*) FILTER (WHERE is_report = 1),
		count(*) FILTER (WHERE is_report = 0), coalesce(sum(report_bytes), 0),
		coalesce(sum(partial_bytes), 0), coalesce(sum(diagnostic_bytes), 0) FROM candidates`
	var totals retentionTotals
	err := tx.QueryRowContext(ctx, query, before, excluded).Scan(
		&totals.Reports, &totals.Runs, &totals.ReportBytes, &totals.PartialBytes, &totals.DiagnosticBytes,
	)
	return totals, err
}

func readRetentionEntry(rows *sql.Rows) (retentionEntry, error) {
	var entry retentionEntry
	var retainedAt int64
	if err := rows.Scan(&entry.ID, &entry.Name, &retainedAt, &entry.IsReport, &entry.EvidenceBytes); err != nil {
		return retentionEntry{}, err
	}
	entry.ReferenceAt = time.UnixMilli(retainedAt).UTC()
	return entry, nil
}

func (store *historyStore) retentionPreview(ctx context.Context, selection retentionSelection, page int) (retentionPreview, error) {
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return retentionPreview{}, err
	}
	defer tx.Rollback()

	if err := selection.checkExclusions(ctx, tx, ""); err != nil {
		return retentionPreview{}, err
	}
	before, excluded := selection.Cutoff.UnixMilli(), selection.exclusionsJSON()
	totals, archiveKey, err := summarizeRetentionCandidates(ctx, tx, before, excluded)
	if err != nil {
		return retentionPreview{}, err
	}
	comparison, err := readRetentionComparison(ctx, tx, selection)
	if err != nil {
		return retentionPreview{}, err
	}
	preview := retentionPreview{
		Cutoff: selection.Cutoff.Format(dateLayout), retentionTotals: totals,
		ArchiveKey: archiveKey, Comparison: comparison, BySize: selection.BySize,
	}
	preview.Pages = max(1, (preview.Reports+preview.Runs+retentionPerPage-1)/retentionPerPage)
	preview.Page = min(max(1, page), preview.Pages)
	rows, err := tx.QueryContext(ctx, retentionList(selection.BySize), before, excluded, retentionPerPage, (preview.Page-1)*retentionPerPage)
	if err != nil {
		return retentionPreview{}, err
	}
	defer rows.Close()
	for rows.Next() {
		entry, err := readRetentionEntry(rows)
		if err != nil {
			return retentionPreview{}, err
		}
		preview.Entries = append(preview.Entries, entry)
	}
	if err := rows.Err(); err != nil {
		return retentionPreview{}, err
	}
	return preview, tx.Commit()
}

func (a *app) viewRetention(r *http.Request, view *retentionPage) int {
	query := r.URL.Query()
	view.Removed = query.Get("retirada") == "1"
	view.HoldSaved = query.Get("proteccion") == "guardada"
	if !query.Has("antiguedad") {
		return http.StatusOK
	}
	view.Days = query.Get("antiguedad")
	view.CompareDays = query.Get("comparar")
	view.Exclude = query.Get("conservar")
	selection, err := readRetentionSelection(query, time.Now())
	if err != nil {
		view.Error = err.Error()
		return http.StatusUnprocessableEntity
	}
	page, err := readHistoryPage(query.Get("pagina"))
	if err != nil {
		view.Error = err.Error()
		return http.StatusUnprocessableEntity
	}
	preview, err := a.history.retentionPreview(r.Context(), selection, page)
	if errors.Is(err, errRetentionUnknownExclusion) {
		view.Error = err.Error()
		return http.StatusUnprocessableEntity
	}
	if err != nil {
		log.Printf("CyberScanner: consultar la vista previa de caducidad: %v", err)
		view.Error = "No se pudo calcular la vista previa de caducidad. Consulta la terminal."
		return http.StatusInternalServerError
	}
	if preview.Page > 1 {
		preview.Previous = selection.pageLink(preview.Page - 1)
	}
	if preview.Page < preview.Pages {
		preview.Next = selection.pageLink(preview.Page + 1)
	}
	preview.Download = "/historial/copia/caducidad.json?" + selection.query().Encode()
	preview.DownloadCSV = "/historial/copia/caducidad.csv?" + selection.query().Encode()
	archiveQuery := selection.query()
	archiveQuery.Set("seleccion", preview.ArchiveKey)
	preview.Archive = "/historial/copia/caducidad.db?" + archiveQuery.Encode()
	preview.Review = "/historial/copia/caducidad/retirar?" + archiveQuery.Encode()
	holdQuery := selection.query()
	holdQuery.Set("pagina", strconv.Itoa(preview.Page))
	preview.HoldAction = retentionHoldsPath + "?" + holdQuery.Encode()
	selection.linkProtectionChanges(&preview)
	selection.BySize = !selection.BySize
	preview.SortLink = selection.pageLink(1)
	view.Preview = &preview
	return http.StatusOK
}

func (selection retentionSelection) linkProtectionChanges(preview *retentionPreview) {
	for i, id := range selection.Excluded {
		changed := selection
		changed.Excluded = slices.Delete(slices.Clone(selection.Excluded), i, i+1)
		preview.Protected = append(preview.Protected, retentionProtection{ID: id, RemoveLink: changed.pageLink(preview.Page)})
	}
	if len(selection.Excluded) >= maxRetentionExclusions {
		return
	}
	for i := range preview.Entries {
		entry := &preview.Entries[i]
		if retentionIDPattern.MatchString(entry.ID) {
			changed := selection
			changed.Excluded = append(slices.Clone(selection.Excluded), entry.ID)
			entry.ProtectLink = changed.pageLink(preview.Page)
		}
	}
}

func readRetentionDays(value string) (int, error) {
	days, err := strconv.Atoi(value)
	if err != nil || days < 1 || days > maxRetentionDays {
		return 0, errors.New("Introduce un número entero de días entre 1 y " + strconv.Itoa(maxRetentionDays) + ".")
	}
	return days, nil
}

func retentionCutoff(value string, days int, now time.Time) (time.Time, error) {
	current := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -days)
	if value == "" {
		return current, nil
	}
	cutoff, err := time.Parse(time.DateOnly, value)
	if err != nil || cutoff.After(current) {
		return time.Time{}, errors.New("La fecha de corte no es válida para esa antigüedad. Vuelve a enviar el formulario.")
	}
	return cutoff, nil
}

func readRetentionSelection(query url.Values, now time.Time) (retentionSelection, error) {
	days, err := readRetentionDays(query.Get("antiguedad"))
	if err != nil {
		return retentionSelection{}, err
	}
	cutoff, err := retentionCutoff(query.Get("corte"), days, now)
	if err != nil {
		return retentionSelection{}, err
	}
	excluded, err := readRetentionExclusions(query.Get("conservar"))
	if err != nil {
		return retentionSelection{}, err
	}
	selection := retentionSelection{Days: days, Cutoff: cutoff, Excluded: excluded, BySize: query.Get("orden") == "tamano"}
	if raw := query.Get("comparar"); raw != "" {
		selection.CompareDays, err = readRetentionDays(raw)
		if err != nil || selection.comparedCutoff().Year() < 0 {
			return retentionSelection{}, errors.New("Elige un plazo comparado válido para la fecha de corte.")
		}
	}
	return selection, nil
}

var (
	retentionIDPattern           = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)
	errRetentionUnknownExclusion = errors.New("Algún identificador que quieres conservar ya no está en el historial o no coincide.")
)

func readRetentionExclusions(value string) ([]string, error) {
	if len(value) > maxRetentionExclusions*81 {
		return nil, errors.New("Indica hasta 20 identificadores de informes o ejecuciones.")
	}
	ids := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	if len(ids) > maxRetentionExclusions {
		return nil, errors.New("Indica hasta 20 identificadores de informes o ejecuciones.")
	}
	for _, id := range ids {
		if !retentionIDPattern.MatchString(id) {
			return nil, errors.New("Revisa los identificadores que quieres conservar. Sepáralos con comas o espacios.")
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

func (selection retentionSelection) exclusionsJSON() string {
	// Una lista de cadenas siempre se puede codificar como JSON.
	data, _ := json.Marshal(selection.Excluded)
	return string(data)
}

func (selection retentionSelection) checkExclusions(ctx context.Context, tx *sql.Tx, prefix string) error {
	if len(selection.Excluded) == 0 {
		return nil
	}
	var unknown bool
	query := `SELECT EXISTS(SELECT 1 FROM json_each(?) AS excluded
		WHERE NOT EXISTS (SELECT 1 FROM ` + prefix + `imports WHERE id = excluded.value)
		  AND NOT EXISTS (SELECT 1 FROM ` + prefix + `scan_runs WHERE id = excluded.value))`
	if err := tx.QueryRowContext(ctx, query, selection.exclusionsJSON()).Scan(&unknown); err != nil {
		return err
	}
	if unknown {
		return errRetentionUnknownExclusion
	}
	return nil
}

func (selection retentionSelection) comparedCutoff() time.Time {
	return selection.Cutoff.AddDate(0, 0, selection.Days-selection.CompareDays)
}

func readRetentionComparison(ctx context.Context, tx *sql.Tx, selection retentionSelection) (*retentionComparison, error) {
	if selection.CompareDays == 0 {
		return nil, nil
	}
	cutoff := selection.comparedCutoff()
	totals, err := readRetentionTotals(ctx, tx, cutoff.UnixMilli(), selection.exclusionsJSON())
	if err != nil {
		return nil, err
	}
	return &retentionComparison{AgeDays: selection.CompareDays, Cutoff: cutoff, Totals: totals}, nil
}

func (selection retentionSelection) query() url.Values {
	query := url.Values{
		"antiguedad": {strconv.Itoa(selection.Days)},
		"corte":      {selection.Cutoff.Format(time.DateOnly)},
	}
	if selection.CompareDays != 0 {
		query.Set("comparar", strconv.Itoa(selection.CompareDays))
	}
	if len(selection.Excluded) != 0 {
		query.Set("conservar", strings.Join(selection.Excluded, ","))
	}
	if selection.BySize {
		query.Set("orden", "tamano")
	}
	return query
}

func (selection retentionSelection) pageLink(page int) string {
	query := selection.query()
	query.Set("pagina", strconv.Itoa(page))
	return "/historial/copia?" + query.Encode() + "#resultado-caducidad"
}
