package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackupVerificationReceiptDownload(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	a.recovery = &browserRecovery{root: filepath.Join(filepath.Dir(history.path), "recuperaciones")}
	defer a.recovery.shutdown()
	id, err := a.persistReport(ctx, "Nombre ficticio que no va en el acta", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	const verifyPath = "/historial/copia/verificar"
	const backupPath = "/historial/copia"
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, backupPath, nil).Result(), http.StatusOK,
		"Descargar acta de verificación (JSON)")
	backup := func() []byte {
		t.Helper()
		response := call(http.MethodPost, backupPath, url.Values{"csrf": {a.csrfKey}, "formato": {"zip"}})
		if response.Code != http.StatusOK {
			t.Fatalf("no se pudo guardar la copia ficticia: %d", response.Code)
		}
		return response.Body.Bytes()
	}
	request := func(data []byte, query, token string) *http.Response {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		if err := writer.WriteField("csrf", token); err != nil {
			t.Fatal(err)
		}
		part, err := writer.CreateFormFile("copia", "archivo-confidencial-ficticio.zip")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "http://"+a.host+verifyPath+query, &body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		req.AddCookie(&http.Cookie{Name: a.cookieName, Value: a.sessionKey})
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, req)
		return w.Result()
	}
	assertReceipt := func(response *http.Response, result string) backupVerificationReceipt {
		t.Helper()
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" ||
			!strings.Contains(response.Header.Get("Content-Disposition"), "acta-verificacion-copia.json") ||
			response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("descarga inesperada: %d %v", response.StatusCode, response.Header)
		}
		if bytes.Contains(data, []byte("archivo-confidencial-ficticio")) ||
			bytes.Contains(data, []byte("Nombre ficticio que no va en el acta")) || bytes.Contains(data, exampleXML) {
			t.Fatal("el acta contiene datos innecesarios")
		}
		var receipt backupVerificationReceipt
		if err := json.Unmarshal(data, &receipt); err != nil {
			t.Fatal(err)
		}
		_, offset := receipt.VerifiedAtUTC.Zone()
		if receipt.SchemaVersion != 1 || receipt.Result != result || receipt.Verification.Reports != 1 ||
			len(receipt.Verification.SHA256) != 64 || receipt.VerifiedAtUTC.IsZero() || offset != 0 ||
			time.Since(receipt.VerifiedAtUTC).Abs() > time.Minute {
			t.Fatalf("acta inesperada: %+v", receipt)
		}
		return receipt
	}

	good := backup()
	initial := assertReceipt(request(good, "?formato=json", a.csrfKey), "structural_only")
	if initial.Verification.Evidence != nil {
		t.Fatal("el acta atribuye una comprobación de evidencias que no se solicitó")
	}
	check := assertReceipt(request(good, "?formato=json&evidencias=1", a.csrfKey), "verified")
	if check.Verification.Evidence == nil || check.Verification.Evidence.Verified != 2 ||
		initial.Verification.SHA256 != check.Verification.SHA256 {
		t.Fatalf("el acta perdió la huella o las evidencias: %+v", check.Verification)
	}
	rejected := request(good, "?formato=json&evidencias=1", "token-incorrecto")
	if rejected.Header.Get("Content-Disposition") != "" {
		t.Fatal("una solicitud no autorizada obtuvo una descarga")
	}
	assertResponse(t, rejected, http.StatusForbidden)

	if _, err := history.db.ExecContext(ctx, "UPDATE imports SET html_sha256 = '' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	legacy := assertReceipt(request(backup(), "?formato=json&evidencias=1", a.csrfKey), "unrecorded_fingerprints")
	if legacy.Verification.Evidence == nil || legacy.Verification.Evidence.Unrecorded != 1 || legacy.Verification.Evidence.Verified != 1 {
		t.Fatalf("el acta confundió la ausencia de huella con la verificación: %+v", legacy.Verification)
	}
	broken := request([]byte("ZIP ficticio incompleto"), "?formato=json&evidencias=1", a.csrfKey)
	if broken.Header.Get("Content-Disposition") != "" {
		t.Fatal("una copia que no pudo verificarse obtuvo un acta")
	}
	assertResponse(t, broken, http.StatusUnprocessableEntity)

	if _, err := history.db.ExecContext(ctx, "UPDATE imports SET original_xml = ? WHERE id = ?", []byte("ejemplo cambiado"), id); err != nil {
		t.Fatal(err)
	}
	altered := backup()
	before, err := os.ReadFile(history.path)
	if err != nil {
		t.Fatal(err)
	}
	discrepancy := assertReceipt(request(altered, "?formato=json&evidencias=1", a.csrfKey), "discrepancies")
	if discrepancy.Verification.Evidence == nil || discrepancy.Verification.Evidence.Changed != 1 {
		t.Fatalf("el acta no señaló la evidencia modificada: %+v", discrepancy.Verification)
	}
	if _, err := os.Stat(a.recovery.root); !os.IsNotExist(err) || a.recovery.active != nil {
		t.Fatalf("la descarga del acta creó una recuperación: %v", err)
	}
	if after, err := os.ReadFile(history.path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("la descarga del acta modificó el historial: %v", err)
	}
}
