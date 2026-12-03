package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const recoveryDate = "20060102T150405Z"

var (
	errRecoveryBusy    = errors.New("Hay otra recuperación en curso.")
	errRecoveryOpen    = errors.New("Cierra la sesión recuperada antes de trabajar con una copia guardada.")
	errRecoveryMissing = errors.New("La copia recuperada ya no está disponible.")
	errRecoverySaved   = errors.New("La copia quedó guardada. Vuelve a intentar abrirla desde la lista.")
)

type browserRecovery struct {
	root   string
	mu     sync.Mutex
	active *recoveredSession
	closed bool
}

type recoveryEntry struct {
	ID, Folder string
	DBBytes    int64
	Origin     *recoveryOrigin
}

func (entry recoveryEntry) DBSize() string { return formatByteSize(entry.DBBytes) }

func (entry recoveryEntry) Date() string {
	stamp, _, _ := strings.Cut(entry.ID, "_")
	date, _ := time.Parse(recoveryDate, stamp)
	return date.UTC().Format(dateLayout)
}

func isRecoveryName(name string) bool {
	stamp, token, found := strings.Cut(name, "_")
	if !found || len(token) < 26 || len(token) > 128 || strings.ContainsFunc(token, func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < '2' || r > '7')
	}) {
		return false
	}
	_, err := time.Parse(recoveryDate, stamp)
	return err == nil
}

// No se aceptan rutas elegidas por el navegador. El nombre se busca entre las carpetas propias.
func (recovery *browserRecovery) entries() ([]recoveryEntry, error) {
	info, err := os.Lstat(recovery.root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("la ruta de recuperaciones debe ser una carpeta local")
	}
	files, err := os.ReadDir(recovery.root)
	if err != nil {
		return nil, err
	}
	var entries []recoveryEntry
	for _, file := range files {
		if !file.IsDir() || !isRecoveryName(file.Name()) {
			continue
		}
		folder := filepath.Join(recovery.root, file.Name())
		if info, err := os.Lstat(filepath.Join(folder, historyFilename)); err == nil && info.Mode().IsRegular() {
			entries = append(entries, recoveryEntry{
				ID: file.Name(), Folder: folder, DBBytes: info.Size(), Origin: readRecoveryOrigin(folder),
			})
		}
	}
	slices.Reverse(entries)
	return entries, nil
}

func (recovery *browserRecovery) restore(ctx context.Context, upload *backupUpload, openNow bool) (string, error) {
	if !recovery.mu.TryLock() {
		return "", errRecoveryBusy
	}
	defer recovery.mu.Unlock()
	if recovery.closed {
		return "", errRecoveryBusy
	}
	if recovery.active != nil {
		return "", errRecoveryOpen
	}
	if err := os.Mkdir(recovery.root, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(recovery.root)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("la ruta de recuperaciones debe ser una carpeta local")
	}
	cleanup, err := upload.prepare(ctx)
	if err != nil {
		return "", err
	}
	defer cleanup()
	id := time.Now().UTC().Format(recoveryDate) + "_" + rand.Text()
	entry := recoveryEntry{ID: id, Folder: filepath.Join(recovery.root, id)}
	digest, err := restoreHistoryFromReader(ctx, upload.data, entry.Folder, upload.options)
	if err != nil {
		return "", err
	}
	origin := recoveryOrigin{SchemaVersion: 1, Name: recoveryOriginName(upload.filename), SHA256: digest}
	if origin.Name != "" {
		if err := saveRecoveryOrigin(entry.Folder, origin); err != nil {
			log.Printf("CyberScanner: guardar el origen de la copia recuperada: %v", err)
		} else {
			entry.Origin = &origin
		}
	}
	if !openNow {
		return id, nil
	}
	recovery.active, err = startRecoveredSession(ctx, entry)
	if err != nil {
		return "", errors.Join(errRecoverySaved, err)
	}
	return id, nil
}

func (recovery *browserRecovery) open(ctx context.Context, id string) error {
	if !recovery.mu.TryLock() {
		return errRecoveryBusy
	}
	defer recovery.mu.Unlock()
	if recovery.closed {
		return errRecoveryBusy
	}
	if recovery.active != nil {
		return errRecoveryOpen
	}
	entry, err := recovery.find(id)
	if err != nil {
		return err
	}
	if err := validateHistoryBackup(ctx, filepath.Join(entry.Folder, historyFilename)); err != nil {
		return fmt.Errorf("%w %v", errInvalidHistoryBackup, err)
	}
	recovery.active, err = startRecoveredSession(ctx, entry)
	return err
}

func (recovery *browserRecovery) find(id string) (recoveryEntry, error) {
	if !isRecoveryName(id) {
		return recoveryEntry{}, errRecoveryMissing
	}
	entries, err := recovery.entries()
	if err != nil {
		return recoveryEntry{}, err
	}
	for _, entry := range entries {
		if entry.ID == id {
			return entry, nil
		}
	}
	return recoveryEntry{}, errRecoveryMissing
}

func (recovery *browserRecovery) snapshot(ctx context.Context, id string) (string, func(), error) {
	if !recovery.mu.TryLock() {
		return "", nil, errRecoveryBusy
	}
	defer recovery.mu.Unlock()
	if recovery.closed {
		return "", nil, errRecoveryBusy
	}
	if recovery.active != nil {
		return "", nil, errRecoveryOpen
	}
	entry, err := recovery.find(id)
	if err != nil {
		return "", nil, err
	}
	db, err := sql.Open("sqlite", historyReadOnlyDSN(filepath.Join(entry.Folder, historyFilename)))
	if err != nil {
		return "", nil, err
	}
	defer db.Close()
	return temporaryHistorySnapshot(ctx, db)
}

func (recovery *browserRecovery) closeSession() error {
	if !recovery.mu.TryLock() {
		return errRecoveryBusy
	}
	defer recovery.mu.Unlock()
	recovery.stopActive()
	return nil
}

func (recovery *browserRecovery) shutdown() {
	recovery.mu.Lock()
	defer recovery.mu.Unlock()
	recovery.closed = true
	recovery.stopActive()
}

func (recovery *browserRecovery) stopActive() {
	if recovery.active == nil {
		return
	}
	recovery.active.server.Close()
	<-recovery.active.done
	recovery.active.app.scanner.shutdown()
	if err := recovery.active.app.history.db.Close(); err != nil {
		log.Printf("CyberScanner: cerrar el historial recuperado: %v", err)
	}
	recovery.active = nil
}

type recoveredSession struct {
	entry  recoveryEntry
	app    *app
	server *http.Server
	done   chan struct{}
}

func startRecoveredSession(ctx context.Context, entry recoveryEntry) (*recoveredSession, error) {
	listener, err := listenLocal(0)
	if err != nil {
		return nil, err
	}
	history, err := openHistory(ctx, entry.Folder)
	if err != nil {
		listener.Close()
		return nil, err
	}
	if err := history.recoverScansOnStartup(ctx); err != nil {
		history.db.Close()
		listener.Close()
		return nil, err
	}
	a := newApp(history, listener.Addr().String())
	a.recovered = true
	session := &recoveredSession{
		entry: entry, app: a, server: localHTTPServer(a.handler()), done: make(chan struct{}),
	}
	go func() {
		defer close(session.done)
		if err := session.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("CyberScanner: servir el historial recuperado: %v", err)
		}
	}()
	return session, nil
}
