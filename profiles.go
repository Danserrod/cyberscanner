package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const maxProfileName = 64

var errProfileNameTaken = errors.New("Ya existe un perfil con ese nombre.")

type scanProfile struct {
	ID, Name, Ports               string
	ReadGreeting, ReadCertificate bool
	TimeoutSeconds                int
}

func (p scanProfile) EffectiveTimeout() int { return scanTimeoutSeconds(p.TimeoutSeconds) }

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

func (store *historyStore) profiles(ctx context.Context) ([]scanProfile, error) {
	rows, err := store.db.QueryContext(ctx, `SELECT id, name, ports, read_greeting, read_certificate, timeout_seconds FROM scan_profiles ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var profiles []scanProfile
	for rows.Next() {
		var p scanProfile
		if err := rows.Scan(&p.ID, &p.Name, &p.Ports, &p.ReadGreeting, &p.ReadCertificate, &p.TimeoutSeconds); err != nil {
			return nil, err
		}
		profiles = append(profiles, p)
	}
	return profiles, rows.Err()
}

func (store *historyStore) profile(ctx context.Context, id string) (scanProfile, error) {
	p := scanProfile{ID: id}
	err := store.db.QueryRowContext(ctx, `SELECT name, ports, read_greeting, read_certificate, timeout_seconds FROM scan_profiles WHERE id = ?`, id).Scan(&p.Name, &p.Ports, &p.ReadGreeting, &p.ReadCertificate, &p.TimeoutSeconds)
	return p, err
}

func (store *historyStore) saveProfile(ctx context.Context, p scanProfile) error {
	var result sql.Result
	var err error
	if p.ID == "" {
		result, err = store.db.ExecContext(ctx, `INSERT INTO scan_profiles (id, name, ports, read_greeting, read_certificate, timeout_seconds) VALUES (?, ?, ?, ?, ?, ?)`, rand.Text(), p.Name, p.Ports, p.ReadGreeting, p.ReadCertificate, p.TimeoutSeconds)
	} else {
		result, err = store.db.ExecContext(ctx, `UPDATE scan_profiles SET name = ?, ports = ?, read_greeting = ?, read_certificate = ?, timeout_seconds = ? WHERE id = ?`, p.Name, p.Ports, p.ReadGreeting, p.ReadCertificate, p.TimeoutSeconds, p.ID)
	}
	var dbErr *sqlite.Error
	if errors.As(err, &dbErr) && dbErr.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE {
		return errProfileNameTaken
	}
	return requireProfileChange(result, err)
}

func (store *historyStore) deleteProfile(ctx context.Context, id string) error {
	result, err := store.db.ExecContext(ctx, `DELETE FROM scan_profiles WHERE id = ?`, id)
	return requireProfileChange(result, err)
}

func requireProfileChange(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return sql.ErrNoRows
	}
	return err
}
