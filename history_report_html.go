package main

import (
	"bytes"
	"context"
	"database/sql"
	"io"
)

func (store *historyStore) writeReportHTML(ctx context.Context, output io.Writer, id string) error {
	rows, err := store.db.QueryContext(ctx, `SELECT report_html, coalesce(html_sha256, '') FROM imports WHERE id = ?`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return sql.ErrNoRows
	}
	// RawBytes mantiene el búfer de la consulta hasta cerrar las filas.
	var data sql.RawBytes
	var saved string
	if err := rows.Scan(&data, &saved); err != nil {
		return err
	}
	if err := artifactFingerprint(data, saved).check(false); err != nil {
		return err
	}
	_, err = io.Copy(output, contextReader{ctx: ctx, input: bytes.NewReader(data)})
	return err
}
