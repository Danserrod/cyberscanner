package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const retentionHoldsPath = "/historial/copia/protecciones"

const retentionHoldColumns = `CREATE TABLE retention_holds (
	report_id TEXT UNIQUE REFERENCES imports(id) ON DELETE CASCADE,
	run_id TEXT UNIQUE REFERENCES scan_runs(id) ON DELETE CASCADE,
	protected_at INTEGER NOT NULL CHECK (typeof(protected_at) = 'integer')`
const retentionHoldConstraint = `,
	CHECK ((report_id IS NULL) <> (run_id IS NULL))
)`
const retentionHoldReasonColumn = `reason TEXT NOT NULL DEFAULT '' CHECK (typeof(reason) = 'text' AND length(reason) <= 240)`

const createRetentionHoldsSQL = retentionHoldColumns + retentionHoldConstraint
const createRetentionHoldsWithReasonSQL = retentionHoldColumns + ", " + retentionHoldReasonColumn + retentionHoldConstraint

func migrateRetentionHoldReasons(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "ALTER TABLE retention_holds ADD COLUMN "+retentionHoldReasonColumn)
	return err
}

var errUnknownRetentionHold = errors.New("Ese registro ya no está en el historial.")
var errInvalidRetentionHoldQuery = errors.New("Escribe hasta 160 caracteres para buscar protecciones.")

type retentionHold struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	ProtectedAt time.Time `json:"protected_at_utc"`
	Reason      string    `json:"reason,omitempty"`
}

func (entry retentionHold) Date() string { return entry.ProtectedAt.Format(dateLayout) }

type retentionHoldsPage struct {
	CSRF, Error, ReasonError string
	Saved, Released          bool
	ReasonSaved              bool
	Page, Pages, Total       int
	MaxReason                int
	Previous, Next           string
	Query, Download          string
	DownloadCSV              string
	Action, ReasonAction     string
	Entries                  []retentionHold
}

type retentionHoldControl struct {
	ID, Kind, CSRF, Reason       string
	Available, Direct, Inherited bool
	Linked                       []retentionHoldSource
	MoreLinked                   bool
}

type retentionHoldSource struct {
	ID, Kind, Reason string
}

func (source retentionHoldSource) ManagementURL() string {
	return retentionHoldsURL(retentionHoldsPath, source.ID, 0)
}

func (a *app) retentionHoldControl(ctx context.Context, id, kind string) (retentionHoldControl, error) {
	view := retentionHoldControl{ID: id, Kind: kind, CSRF: a.csrfKey}
	column, table := retentionHoldReference(kind)
	if !retentionIDPattern.MatchString(id) || column == "" {
		return view, nil
	}
	direct := "holds." + column + " = entry.id"
	group := "entry.id"
	relatedReport := ""
	if kind == "ejecucion" {
		group = "entry.report_id"
		relatedReport = " OR holds.report_id = " + group
	}
	const visible = 3
	query := `SELECT coalesce(holds.report_id, holds.run_id, '') AS source_id,
		CASE WHEN holds.report_id IS NULL THEN 'ejecucion' ELSE 'informe' END,
		coalesce(holds.reason, ''), coalesce(` + direct + `, 0) AS direct
		FROM ` + table + ` AS entry LEFT JOIN retention_holds AS holds ON ` + direct + relatedReport +
		` OR holds.run_id IN (SELECT id FROM scan_runs WHERE report_id = ` + group + `)
		WHERE entry.id = ? ORDER BY direct DESC, holds.protected_at DESC, source_id LIMIT ?`
	rows, err := a.history.db.QueryContext(ctx, query, id, visible+2)
	if err != nil {
		return view, err
	}
	defer rows.Close()
	for rows.Next() {
		var source retentionHoldSource
		var own bool
		if err := rows.Scan(&source.ID, &source.Kind, &source.Reason, &own); err != nil {
			return view, err
		}
		view.Available = true
		if source.ID == "" {
			continue
		}
		if own {
			view.Direct, view.Reason = true, source.Reason
		} else {
			view.Inherited = true
			if len(view.Linked) < visible {
				view.Linked = append(view.Linked, source)
			} else {
				view.MoreLinked = true
			}
		}
	}
	return view, rows.Err()
}

func retentionHoldReference(kind string) (column, table string) {
	switch kind {
	case "informe":
		return "report_id", "imports"
	case "ejecucion":
		return "run_id", "scan_runs"
	default:
		return "", ""
	}
}

func (store *historyStore) changeRetentionHold(ctx context.Context, id, kind string, keep bool) error {
	if keep {
		_, err := store.saveRetentionHold(ctx, id, kind, nil)
		return err
	}
	column, _ := retentionHoldReference(kind)
	if column == "" {
		return errUnknownRetentionHold
	}
	_, err := store.db.ExecContext(ctx, "DELETE FROM retention_holds WHERE "+column+" = ?", id)
	return err
}

type savedRetentionHold struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	ProtectedAt time.Time `json:"protected_at_utc"`
	Reason      string    `json:"reason,omitempty"`
}

func (store *historyStore) saveRetentionHold(ctx context.Context, id, kind string, reason *string) (savedRetentionHold, error) {
	column, table := retentionHoldReference(kind)
	if column == "" {
		return savedRetentionHold{}, errUnknownRetentionHold
	}
	hold := savedRetentionHold{ID: id, Kind: kind}
	var protected int64
	err := store.db.QueryRowContext(ctx, "INSERT INTO retention_holds ("+column+", protected_at, reason) "+
		"SELECT id, ?1, coalesce(?2, '') FROM "+table+" WHERE id = ?3 "+
		"ON CONFLICT("+column+") DO UPDATE SET reason = coalesce(?2, retention_holds.reason) RETURNING protected_at, reason",
		time.Now().UTC().UnixMilli(), reason, id).Scan(&protected, &hold.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return savedRetentionHold{}, errUnknownRetentionHold
	}
	if err != nil {
		return savedRetentionHold{}, err
	}
	hold.ProtectedAt = time.UnixMilli(protected).UTC()
	return hold, nil
}

const retentionHoldsJoin = ` FROM retention_holds AS holds
	LEFT JOIN imports ON imports.id = holds.report_id LEFT JOIN scan_runs ON scan_runs.id = holds.run_id`

func parseRetentionHoldQuery(value string) (string, error) {
	term := strings.TrimSpace(value)
	if !utf8.ValidString(term) || utf8.RuneCountInString(term) > 160 {
		return "", errInvalidRetentionHoldQuery
	}
	return term, nil
}

func retentionHoldFilter(term string) (string, []any) {
	if term == "" {
		return "", nil
	}
	query := strings.ToLower(term)
	return ` WHERE instr(cyberscanner_lower(coalesce(holds.report_id, holds.run_id)), ?) > 0
		OR instr(cyberscanner_lower(coalesce(imports.source, scan_runs.target)), ?) > 0
		OR instr(cyberscanner_lower(holds.reason), ?) > 0`, []any{query, query, query}
}

func (store *historyStore) retentionHolds(ctx context.Context, page int, query string) (retentionHoldsPage, error) {
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return retentionHoldsPage{}, err
	}
	defer tx.Rollback()
	var view retentionHoldsPage
	where, args := retentionHoldFilter(query)
	if err := tx.QueryRowContext(ctx, "SELECT count(*)"+retentionHoldsJoin+where, args...).Scan(&view.Total); err != nil {
		return view, err
	}
	view.Pages = max(1, (view.Total+retentionPerPage-1)/retentionPerPage)
	view.Page = min(max(page, 1), view.Pages)
	view.Entries, err = readRetentionHolds(ctx, tx, query, retentionPerPage, (view.Page-1)*retentionPerPage)
	if err != nil {
		return view, err
	}
	return view, tx.Commit()
}

func readRetentionHolds(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, term string, limit, offset int) ([]retentionHold, error) {
	where, args := retentionHoldFilter(term)
	rows, err := db.QueryContext(ctx, `SELECT coalesce(holds.report_id, holds.run_id) AS id,
		coalesce(imports.source, scan_runs.target), CASE WHEN holds.report_id IS NULL THEN 'ejecucion' ELSE 'informe' END AS kind,
		holds.protected_at, holds.reason`+retentionHoldsJoin+where+
		" ORDER BY holds.protected_at DESC, kind, id LIMIT ? OFFSET ?", append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := []retentionHold{}
	for rows.Next() {
		var entry retentionHold
		var stamp int64
		if err := rows.Scan(&entry.ID, &entry.Name, &entry.Kind, &stamp, &entry.Reason); err != nil {
			return nil, err
		}
		entry.ProtectedAt = time.UnixMilli(stamp).UTC()
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func (store *historyStore) exportRetentionHolds(ctx context.Context, value string, csv bool) ([]byte, error) {
	term, err := parseRetentionHoldQuery(value)
	if err != nil {
		return nil, err
	}
	entries, err := readRetentionHolds(ctx, store.db, term, -1, 0)
	if err != nil {
		return nil, err
	}
	if csv {
		return retentionHoldsCSV(entries)
	}
	document := struct {
		SchemaVersion int             `json:"schema_version"`
		Total         int             `json:"total"`
		Protections   []retentionHold `json:"protections"`
	}{SchemaVersion: 1, Total: len(entries), Protections: entries}
	data, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func (a *app) downloadRetentionHolds(w http.ResponseWriter, r *http.Request) {
	csv := strings.HasSuffix(r.URL.Path, ".csv")
	data, err := a.history.exportRetentionHolds(r.Context(), r.URL.Query().Get("q"), csv)
	if err != nil {
		if errors.Is(err, errInvalidRetentionHoldQuery) {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		serverError(w, err)
		return
	}
	if csv {
		downloadAttachment(w, "protecciones-caducidad.csv", "text/csv; charset=utf-8", data)
		return
	}
	downloadJSON(w, "protecciones-caducidad.json", data)
}

func (a *app) viewRetentionHolds(w http.ResponseWriter, r *http.Request) {
	page, err := readHistoryPage(r.URL.Query().Get("pagina"))
	if err != nil {
		renderPage(w, http.StatusBadRequest, "retention-holds.html", retentionHoldsPage{Error: err.Error()})
		return
	}
	a.renderRetentionHolds(w, r, http.StatusOK, page, "")
}

func retentionHoldsQuery(term string, page int) url.Values {
	query := make(url.Values)
	if term != "" {
		query.Set("q", term)
	}
	if page > 1 {
		query.Set("pagina", strconv.Itoa(page))
	}
	return query
}

func retentionHoldsURL(path, term string, page int) string {
	return (&url.URL{Path: path, RawQuery: retentionHoldsQuery(term, page).Encode()}).String()
}

func (a *app) renderRetentionHolds(w http.ResponseWriter, r *http.Request, status, page int, reasonError string) {
	query := r.URL.Query()
	term, err := parseRetentionHoldQuery(query.Get("q"))
	if err != nil {
		renderPage(w, http.StatusUnprocessableEntity, "retention-holds.html", retentionHoldsPage{Error: err.Error()})
		return
	}
	view, err := a.history.retentionHolds(r.Context(), page, term)
	if err != nil {
		serverError(w, err)
		return
	}
	view.CSRF = a.csrfKey
	view.MaxReason = maxRetentionHoldReason
	view.ReasonError = reasonError
	view.Query = term
	view.Download = retentionHoldsURL(retentionHoldsPath+".json", term, 0)
	view.DownloadCSV = retentionHoldsURL(retentionHoldsPath+".csv", term, 0)
	view.Action = retentionHoldsURL(retentionHoldsPath, term, view.Page)
	view.ReasonAction = retentionHoldsURL(retentionHoldsPath+"/motivo", term, 0)
	view.Saved = query.Get("guardada") == "1"
	view.Released = query.Get("retirada") == "1"
	view.ReasonSaved = query.Get("motivo") == "guardado"
	if view.Page > 1 {
		view.Previous = retentionHoldsURL(retentionHoldsPath, term, view.Page-1)
	}
	if view.Page < view.Pages {
		view.Next = retentionHoldsURL(retentionHoldsPath, term, view.Page+1)
	}
	renderPage(w, status, "retention-holds.html", view)
}

func (a *app) changeRetentionHold(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	id, kind, action := r.PostForm.Get("id"), r.PostForm.Get("tipo"), r.PostForm.Get("accion")
	if !retentionIDPattern.MatchString(id) || (action != "guardar" && action != "quitar") {
		renderPage(w, http.StatusBadRequest, "retention-holds.html", retentionHoldsPage{Error: "Selecciona una protección y vuelve a intentarlo."})
		return
	}
	query := r.URL.Query()
	term, err := parseRetentionHoldQuery(query.Get("q"))
	if err != nil {
		renderPage(w, http.StatusUnprocessableEntity, "retention-holds.html", retentionHoldsPage{Error: err.Error()})
		return
	}
	page, err := readHistoryPage(query.Get("pagina"))
	if err != nil {
		renderPage(w, http.StatusBadRequest, "retention-holds.html", retentionHoldsPage{Error: err.Error()})
		return
	}
	params := retentionHoldsQuery(term, page)
	params.Set("retirada", "1")
	location := retentionHoldsPath + "?" + params.Encode()
	if action == "guardar" {
		params.Del("retirada")
		params.Set("guardada", "1")
		location = retentionHoldsPath + "?" + params.Encode()
		if query.Has("antiguedad") {
			selection, err := readRetentionSelection(query, time.Now())
			if err != nil {
				renderPage(w, http.StatusBadRequest, "retention-holds.html", retentionHoldsPage{Error: err.Error()})
				return
			}
			params := selection.query()
			params.Set("pagina", strconv.Itoa(page))
			params.Set("proteccion", "guardada")
			location = "/historial/copia?" + params.Encode() + "#resultado-caducidad"
		}
	}
	if r.PostForm.Get("volver") == "detalle" {
		switch kind {
		case "informe":
			location = "/informes/" + url.PathEscape(id) + "/evidencias#proteccion-caducidad"
		case "ejecucion":
			location = "/escaneos/" + url.PathEscape(id) + "#proteccion-caducidad"
		}
	}
	if err := a.history.changeRetentionHold(r.Context(), id, kind, action == "guardar"); err != nil {
		switch {
		case errors.Is(err, errUnknownRetentionHold):
			renderPage(w, http.StatusNotFound, "retention-holds.html", retentionHoldsPage{Error: err.Error()})
		case historyStorageFull(err):
			renderPage(w, http.StatusInsufficientStorage, "retention-holds.html", retentionHoldsPage{Error: historyWriteSpaceMessage})
		default:
			serverError(w, err)
		}
		return
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}
