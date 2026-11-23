package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const maxProfileName = 64

var (
	errProfileNameTaken = errors.New("Ya existe un perfil con ese nombre.")
	errProfileChanged   = errors.New("El perfil cambió desde que lo abriste. Abre el perfil actual para volver a aplicar tus cambios.")
)

type scanProfile struct {
	ID, Name, Ports               string
	ReadGreeting, ReadCertificate bool
	TimeoutSeconds                int
	Revision                      int64
	ModifiedAt                    time.Time
}

func (p scanProfile) EffectiveTimeout() int { return scanTimeoutSeconds(p.TimeoutSeconds) }

func (p scanProfile) ModifiedDate() string {
	if p.ModifiedAt.IsZero() {
		return ""
	}
	return p.ModifiedAt.UTC().Format(dateLayout)
}

func (p *scanProfile) validate() error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || !utf8.ValidString(p.Name) || utf8.RuneCountInString(p.Name) > maxProfileName {
		return errors.New("Escribe un nombre de entre 1 y 64 caracteres.")
	}
	if strings.ContainsFunc(p.Name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return errors.New("El nombre del perfil contiene caracteres no admitidos.")
	}
	ports, err := normalizeScanPorts(p.Ports)
	if err != nil {
		return err
	}
	p.Ports = ports
	return nil
}

const selectProfile = `SELECT id, name, ports, read_greeting, read_certificate, timeout_seconds,
	edit_revision, modified_at FROM scan_profiles`

func readProfile(row interface{ Scan(...any) error }) (scanProfile, error) {
	var p scanProfile
	var modified sql.NullInt64
	err := row.Scan(&p.ID, &p.Name, &p.Ports, &p.ReadGreeting, &p.ReadCertificate, &p.TimeoutSeconds,
		&p.Revision, &modified)
	if modified.Valid {
		p.ModifiedAt = time.UnixMilli(modified.Int64).UTC()
	}
	return p, err
}

func (store *historyStore) profiles(ctx context.Context) ([]scanProfile, error) {
	rows, err := store.db.QueryContext(ctx, selectProfile+" ORDER BY name, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var profiles []scanProfile
	for rows.Next() {
		p, err := readProfile(rows)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, p)
	}
	return profiles, rows.Err()
}

func (store *historyStore) profile(ctx context.Context, id string) (scanProfile, error) {
	return readProfile(store.db.QueryRowContext(ctx, selectProfile+" WHERE id = ?", id))
}

func (store *historyStore) saveProfile(ctx context.Context, p scanProfile) error {
	var result sql.Result
	var err error
	modified := time.Now().UnixMilli()
	if p.ID == "" {
		result, err = store.db.ExecContext(ctx, `INSERT INTO scan_profiles
			(id, name, ports, read_greeting, read_certificate, timeout_seconds, modified_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			rand.Text(), p.Name, p.Ports, p.ReadGreeting, p.ReadCertificate, p.TimeoutSeconds, modified)
	} else {
		result, err = store.db.ExecContext(ctx, `UPDATE scan_profiles SET
			name = ?, ports = ?, read_greeting = ?, read_certificate = ?, timeout_seconds = ?,
			modified_at = ?, edit_revision = edit_revision + 1 WHERE id = ? AND edit_revision = ?`,
			p.Name, p.Ports, p.ReadGreeting, p.ReadCertificate, p.TimeoutSeconds, modified, p.ID, p.Revision)
	}
	var dbErr *sqlite.Error
	if errors.As(err, &dbErr) && dbErr.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE {
		return errProfileNameTaken
	}
	return store.requireProfileChange(ctx, p.ID, result, err)
}

func (store *historyStore) deleteProfile(ctx context.Context, id string, revision int64) error {
	result, err := store.db.ExecContext(ctx, `DELETE FROM scan_profiles WHERE id = ? AND edit_revision = ?`, id, revision)
	return store.requireProfileChange(ctx, id, result, err)
}

func (store *historyStore) requireProfileChange(ctx context.Context, id string, result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 0 {
		return err
	}
	if id == "" {
		return sql.ErrNoRows
	}
	var exists int
	if err := store.db.QueryRowContext(ctx, "SELECT 1 FROM scan_profiles WHERE id = ?", id).Scan(&exists); err != nil {
		return err
	}
	return errProfileChanged
}
