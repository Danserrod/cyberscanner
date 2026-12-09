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
	errRecoveryOpen    = errors.New("Cierra la sesión recuperada antes de abrir otra copia.")
	errRecoveryMissing = errors.New("La copia recuperada ya no está disponible.")
	errRecoverySaved   = errors.New("La copia quedó guardada. Vuelve a intentar abrirla desde la lista.")
	errRecoveryRenamed = errors.New("El nombre cambió. Revisa el nombre actual antes de volver a guardarlo.")
)

type browserRecovery struct {
	root   string
	mu     sync.Mutex
	active *recoveredSession
	closed bool
}

type recoveryEntry struct {
	ID, Folder string
	Label      string
	DBBytes    int64
	Origin     *recoveryOrigin
}

func (entry recoveryEntry) DBSize() string { return formatByteSize(entry.DBBytes) }

func (entry recoveryEntry) Date() string { return entry.recoveredAt().Format(dateLayout) }

func (entry recoveryEntry) recoveredAt() time.Time {
	stamp, _, _ := strings.Cut(entry.ID, "_")
	date, _ := time.Parse(recoveryDate, stamp)
	return date.UTC()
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

func (recovery *browserRecovery) checkRoot() error {
	info, err := os.Lstat(recovery.root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("la ruta de recuperaciones debe ser una carpeta local")
	}
	return nil
}

func (recovery *browserRecovery) entries() ([]recoveryEntry, error) {
	if err := recovery.checkRoot(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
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
		if entry, err := recovery.readEntry(file.Name()); err == nil {
			entries = append(entries, entry)
		}
	}
	slices.Reverse(entries)
	return entries, nil
}

func (recovery *browserRecovery) readEntry(id string) (recoveryEntry, error) {
	folder := filepath.Join(recovery.root, id)
	info, err := os.Lstat(filepath.Join(folder, historyFilename))
	if errors.Is(err, os.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
		return recoveryEntry{}, errRecoveryMissing
	}
	if err != nil {
		return recoveryEntry{}, err
	}
	return recoveryEntry{ID: id, Folder: folder, DBBytes: info.Size()}, nil
}

func (recovery *browserRecovery) restore(ctx context.Context, upload *backupUpload, openNow bool) (string, error) {
	if !recovery.mu.TryLock() {
		return "", errRecoveryBusy
	}
	defer recovery.mu.Unlock()
	if recovery.closed {
		return "", errRecoveryBusy
	}
	if openNow && recovery.active != nil {
		return "", errRecoveryOpen
	}
	entry, err := recovery.newEntry()
	if err != nil {
		return "", err
	}
	cleanup, err := upload.prepare(ctx)
	if err != nil {
		return "", err
	}
	defer cleanup()
	upload.options.originName = recoveryOriginName(upload.filename)
	_, err = restoreHistoryFromReader(ctx, upload.data, entry.Folder, upload.options)
	if err != nil {
		return "", err
	}
	if !openNow {
		return entry.ID, nil
	}
	entry.Origin = readRecoveryOrigin(entry.Folder)
	recovery.active, err = startRecoveredSession(ctx, entry)
	if err != nil {
		return "", errors.Join(errRecoverySaved, err)
	}
	return entry.ID, nil
}

func (recovery *browserRecovery) newEntry() (recoveryEntry, error) {
	if err := os.Mkdir(recovery.root, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return recoveryEntry{}, err
	}
	if err := recovery.checkRoot(); err != nil {
		return recoveryEntry{}, err
	}
	id := time.Now().UTC().Format(recoveryDate) + "_" + rand.Text()
	return recoveryEntry{ID: id, Folder: filepath.Join(recovery.root, id)}, nil
}

func saveRecoveryFromBackup(ctx context.Context, directory, source string, options restoreOptions) (recoveryIndexEntry, error) {
	if err := ctx.Err(); err != nil {
		return recoveryIndexEntry{}, err
	}
	source, err := filepath.Abs(source)
	if err != nil {
		return recoveryIndexEntry{}, err
	}
	if _, err := os.Stat(source); err != nil {
		return recoveryIndexEntry{}, fmt.Errorf("leer el archivo o carpeta de origen: %w", err)
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return recoveryIndexEntry{}, fmt.Errorf("preparar la carpeta del historial: %w", err)
	}
	recovery := browserRecovery{root: filepath.Join(directory, "recuperaciones")}
	entry, err := recovery.newEntry()
	if err != nil {
		return recoveryIndexEntry{}, err
	}
	options.originName = recoveryOriginName(source)
	if err := restoreHistory(ctx, source, entry.Folder, options); err != nil {
		return recoveryIndexEntry{}, err
	}
	entry, err = recovery.find(entry.ID)
	if err != nil {
		return recoveryIndexEntry{}, err
	}
	return entry.indexEntry(), nil
}

func (recovery *browserRecovery) saveRetentionSelection(ctx context.Context, history *historyStore, selection retentionSelection, key string) (string, error) {
	name := "CyberScanner-seleccion-" + selection.Cutoff.Format(time.DateOnly) + ".db"
	return recovery.saveGeneratedBackup(ctx, name, func(path string) error {
		_, err := history.writeRetentionArchive(ctx, path, selection, key)
		return err
	})
}

func (recovery *browserRecovery) saveFullHistory(ctx context.Context, history *historyStore) (string, error) {
	name := "CyberScanner-historial-" + time.Now().UTC().Format(recoveryDate) + ".db"
	return recovery.saveGeneratedBackup(ctx, name, func(path string) error {
		return writeHistorySnapshot(ctx, history.db, path)
	})
}

func (recovery *browserRecovery) saveGeneratedBackup(ctx context.Context, name string, generate func(string) error) (string, error) {
	if !recovery.mu.TryLock() {
		return "", errRecoveryBusy
	}
	defer recovery.mu.Unlock()
	if recovery.closed {
		return "", errRecoveryBusy
	}
	entry, err := recovery.newEntry()
	if err != nil {
		return "", err
	}
	options := restoreOptions{
		checkEvidence: true, issueLimit: webEvidenceIssueLimit,
		originName: name,
	}
	_, err = stageHistoryRestore(ctx, entry.Folder, options, func(output *os.File) (string, error) {
		path := output.Name()
		if err := output.Close(); err != nil {
			return "", err
		}
		if err := generate(path); err != nil {
			return "", err
		}
		file, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return "", err
		}
		defer file.Close()
		if err := file.Sync(); err != nil {
			return "", err
		}
		return hashHistoryBackup(ctx, file)
	})
	if err != nil {
		return "", err
	}
	return entry.ID, nil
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
	// Solo se admiten identificadores generados por CyberScanner y carpetas locales.
	if !isRecoveryName(id) {
		return recoveryEntry{}, errRecoveryMissing
	}
	if err := recovery.checkRoot(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return recoveryEntry{}, errRecoveryMissing
		}
		return recoveryEntry{}, err
	}
	folder, err := os.Lstat(filepath.Join(recovery.root, id))
	if errors.Is(err, os.ErrNotExist) || (err == nil && !folder.IsDir()) {
		return recoveryEntry{}, errRecoveryMissing
	}
	if err != nil {
		return recoveryEntry{}, err
	}
	entry, err := recovery.readEntry(id)
	if err != nil {
		return recoveryEntry{}, err
	}
	entry.loadMetadata()
	return entry, nil
}

func (recovery *browserRecovery) rename(id, previous, value string) error {
	label, err := parseRecoveryLabel(value)
	if err != nil {
		return err
	}
	if !recovery.mu.TryLock() {
		return errRecoveryBusy
	}
	defer recovery.mu.Unlock()
	if recovery.closed {
		return errRecoveryBusy
	}
	entry, err := recovery.find(id)
	if err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(recovery.root, recoveryNamesLock), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := tryFileLock(lock); err != nil {
		if errors.Is(err, errFileLocked) {
			return errRecoveryBusy
		}
		return err
	}
	// Lee el nombre con el bloqueo tomado para coordinar también otras instancias.
	current := readRecoveryLabel(entry.Folder)
	if current != previous {
		return errRecoveryRenamed
	}
	if current == label {
		return nil
	}
	return saveRecoveryMetadata(entry.Folder, recoveryLabelFile, []byte(label), true)
}

func (recovery *browserRecovery) snapshot(ctx context.Context, id string) (string, func(), error) {
	if !recovery.mu.TryLock() {
		return "", nil, errRecoveryBusy
	}
	defer recovery.mu.Unlock()
	if recovery.closed {
		return "", nil, errRecoveryBusy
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

func (recovery *browserRecovery) verify(ctx context.Context, id string) (backupVerification, error) {
	path, cleanup, err := recovery.snapshot(ctx, id)
	if err != nil {
		return backupVerification{}, err
	}
	defer cleanup()
	return verifyHistoryBackupWithOptions(ctx, path, backupVerificationOptions{checkEvidence: true, issueLimit: webEvidenceIssueLimit})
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
