package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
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
	Entries                  []retentionHold
}

type retentionHoldControl struct {
	ID, Kind, CSRF               string
	Available, Direct, Inherited bool
}

func (a *app) retentionHoldControl(ctx context.Context, id, kind string) (retentionHoldControl, error) {
	view := retentionHoldControl{ID: id, Kind: kind, CSRF: a.csrfKey}
	if !retentionIDPattern.MatchString(id) {
		return view, nil
	}
	const linkedHold = `EXISTS(SELECT 1 FROM scan_runs AS associated
		JOIN retention_holds AS holds ON holds.run_id = associated.id WHERE associated.report_id = `
	query := `SELECT EXISTS(SELECT 1 FROM retention_holds WHERE report_id = entry.id), ` + linkedHold +
		`entry.id) FROM imports AS entry WHERE entry.id = ?`
	if kind == "ejecucion" {
		query = `SELECT EXISTS(SELECT 1 FROM retention_holds WHERE run_id = entry.id),
			EXISTS(SELECT 1 FROM retention_holds WHERE report_id = entry.report_id) OR ` + linkedHold +
			`entry.report_id AND associated.id <> entry.id) FROM scan_runs AS entry WHERE entry.id = ?`
	}
	err := a.history.db.QueryRowContext(ctx, query, id).Scan(&view.Direct, &view.Inherited)
	if errors.Is(err, sql.ErrNoRows) {
		return view, nil
	}
	view.Available = err == nil
	return view, err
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
	column, table := retentionHoldReference(kind)
	if column == "" {
		return errUnknownRetentionHold
	}
	if !keep {
		_, err := store.db.ExecContext(ctx, "DELETE FROM retention_holds WHERE "+column+" = ?", id)
		return err
	}
	var protected int64
	err := store.db.QueryRowContext(ctx, "INSERT INTO retention_holds ("+column+", protected_at) "+
		"SELECT id, ? FROM "+table+" WHERE id = ? ON CONFLICT("+column+") DO UPDATE SET protected_at = retention_holds.protected_at "+
		"RETURNING protected_at", time.Now().UTC().UnixMilli(), id).Scan(&protected)
	if errors.Is(err, sql.ErrNoRows) {
		return errUnknownRetentionHold
	}
	return err
}

func (store *historyStore) retentionHolds(ctx context.Context, page int) (retentionHoldsPage, error) {
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return retentionHoldsPage{}, err
	}
	defer tx.Rollback()
	var view retentionHoldsPage
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM retention_holds").Scan(&view.Total); err != nil {
		return view, err
	}
	view.Pages = max(1, (view.Total+retentionPerPage-1)/retentionPerPage)
	view.Page = min(max(page, 1), view.Pages)
	view.Entries, err = readRetentionHolds(ctx, tx, retentionPerPage, (view.Page-1)*retentionPerPage)
	if err != nil {
		return view, err
	}
	return view, tx.Commit()
}

func readRetentionHolds(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, limit, offset int) ([]retentionHold, error) {
	rows, err := db.QueryContext(ctx, `SELECT coalesce(holds.report_id, holds.run_id) AS id,
		coalesce(imports.source, scan_runs.target), CASE WHEN holds.report_id IS NULL THEN 'ejecucion' ELSE 'informe' END AS kind,
		holds.protected_at, holds.reason FROM retention_holds AS holds
		LEFT JOIN imports ON imports.id = holds.report_id LEFT JOIN scan_runs ON scan_runs.id = holds.run_id
		ORDER BY holds.protected_at DESC, kind, id LIMIT ? OFFSET ?`, limit, offset)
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

func (store *historyStore) retentionHoldsJSON(ctx context.Context) ([]byte, error) {
	entries, err := readRetentionHolds(ctx, store.db, -1, 0)
	if err != nil {
		return nil, err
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
	data, err := a.history.retentionHoldsJSON(r.Context())
	if err != nil {
		serverError(w, err)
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

func (a *app) renderRetentionHolds(w http.ResponseWriter, r *http.Request, status, page int, reasonError string) {
	view, err := a.history.retentionHolds(r.Context(), page)
	if err != nil {
		serverError(w, err)
		return
	}
	view.CSRF = a.csrfKey
	view.MaxReason = maxRetentionHoldReason
	view.ReasonError = reasonError
	query := r.URL.Query()
	view.Saved = query.Get("guardada") == "1"
	view.Released = query.Get("retirada") == "1"
	view.ReasonSaved = query.Get("motivo") == "guardado"
	if view.Page > 1 {
		view.Previous = retentionHoldsPath + "?pagina=" + strconv.Itoa(view.Page-1)
	}
	if view.Page < view.Pages {
		view.Next = retentionHoldsPath + "?pagina=" + strconv.Itoa(view.Page+1)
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
	location := retentionHoldsPath + "?retirada=1"
	if action == "guardar" {
		location = retentionHoldsPath + "?guardada=1"
		if query.Has("antiguedad") {
			selection, err := readRetentionSelection(query, time.Now())
			if err != nil {
				renderPage(w, http.StatusBadRequest, "retention-holds.html", retentionHoldsPage{Error: err.Error()})
				return
			}
			page, err := readHistoryPage(query.Get("pagina"))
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
