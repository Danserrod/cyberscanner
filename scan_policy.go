package main

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"unicode"
)

const maxPolicyAddresses = 64

var (
	errScanPolicyTarget = errors.New("La dirección elegida queda fuera del alcance configurado.")
	errScanPolicyReview = errors.New("El alcance configurado cambió. Vuelve a revisar el escaneo.")
)

type scanPolicy string

func parseScanPolicy(input string) (scanPolicy, error) {
	fields := strings.FieldsFunc(input, func(r rune) bool { return unicode.IsSpace(r) || r == ',' })
	if len(fields) > maxPolicyAddresses {
		return "", errors.New("Introduce hasta 64 direcciones IP, una por línea.")
	}
	addresses := make([]netip.Addr, 0, len(fields))
	for _, field := range fields {
		address, err := netip.ParseAddr(field)
		if err != nil || !scanIPAllowed(address) {
			return "", errors.New("La lista admite direcciones IPv4 o IPv6 individuales, sin rangos.")
		}
		addresses = append(addresses, address.Unmap())
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	addresses = slices.Compact(addresses)
	lines := make([]string, len(addresses))
	for index, address := range addresses {
		lines[index] = address.String()
	}
	return scanPolicy(strings.Join(lines, "\n")), nil
}

func (policy scanPolicy) Allows(addr netip.Addr) bool {
	return policy == "" || strings.Contains("\n"+string(policy)+"\n", "\n"+addr.Unmap().String()+"\n")
}

func (store *historyStore) scanPolicy(ctx context.Context) (scanPolicy, error) {
	var policy scanPolicy
	err := store.db.QueryRowContext(ctx, "SELECT allowed_ips FROM scan_settings WHERE id = 1").Scan(&policy)
	return policy, err
}

func (store *historyStore) saveScanPolicy(ctx context.Context, policy scanPolicy) error {
	var id int
	return store.db.QueryRowContext(ctx, "UPDATE scan_settings SET allowed_ips = ? WHERE id = 1 RETURNING id", string(policy)).Scan(&id)
}

type scanSettingsPage struct {
	Addresses, CSRF, Error        string
	RetentionDays, RetentionError string
	MaxRetentionDays              int
	Saved, RetentionSaved         bool
}

func (a *app) settingsPage(ctx context.Context) (scanSettingsPage, error) {
	page := scanSettingsPage{CSRF: a.csrfKey, MaxRetentionDays: maxRetentionDays}
	err := a.history.db.QueryRowContext(ctx, "SELECT allowed_ips, retention_days FROM scan_settings WHERE id = 1").
		Scan(&page.Addresses, &page.RetentionDays)
	return page, err
}

func (a *app) viewScanSettings(w http.ResponseWriter, r *http.Request) {
	page, err := a.settingsPage(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	page.Saved = r.URL.Query().Get("guardada") == "1"
	page.RetentionSaved = r.URL.Query().Get("plazo_guardado") == "1"
	renderPage(w, http.StatusOK, "settings.html", page)
}

func (a *app) saveScanSettings(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	input := r.PostForm.Get("allowed_ips")
	policy, err := parseScanPolicy(input)
	if err != nil {
		page, loadErr := a.settingsPage(r.Context())
		if loadErr != nil {
			serverError(w, loadErr)
			return
		}
		page.Addresses, page.Error = input, err.Error()
		renderPage(w, http.StatusUnprocessableEntity, "settings.html", page)
		return
	}
	if err := a.history.saveScanPolicy(r.Context(), policy); err != nil {
		serverError(w, err)
		return
	}
	http.Redirect(w, r, "/configuracion?guardada=1", http.StatusSeeOther)
}

func (a *app) saveRetentionSettings(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	input := r.PostForm.Get("retention_days")
	days, err := readRetentionDays(input)
	if err != nil {
		page, loadErr := a.settingsPage(r.Context())
		if loadErr != nil {
			serverError(w, loadErr)
			return
		}
		page.RetentionDays, page.RetentionError = input, err.Error()
		renderPage(w, http.StatusUnprocessableEntity, "settings.html", page)
		return
	}
	if err := a.history.saveSuggestedRetentionDays(r.Context(), days); err != nil {
		serverError(w, err)
		return
	}
	http.Redirect(w, r, "/configuracion?plazo_guardado=1#caducidad", http.StatusSeeOther)
}
