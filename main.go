package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

var version = "desarrollo"

func main() {
	if runNmapWatchMode() {
		return
	}
	port := flag.Int("port", 8080, "puerto local; 0 elige uno libre")
	dataDir := flag.String("data-dir", "", "carpeta del historial (por defecto, datos locales del usuario)")
	restore := flag.String("restore", "", "abrir una copia del historial en la carpeta nueva indicada con -data-dir")
	showVersion := flag.Bool("version", false, "mostrar la versión y salir")
	flag.Parse()
	if *showVersion {
		fmt.Println("CyberScanner", version)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *restore != "" {
		if err := restoreHistory(ctx, *restore, *dataDir); err != nil {
			if errors.Is(err, context.Canceled) {
				log.Fatal("Recuperación cancelada.")
			}
			if historyStorageFull(err) {
				log.Fatal(recoveryStorageFullMessage)
			}
			log.Fatal(err)
		}
	}
	if err := run(ctx, *port, *dataDir); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func run(ctx context.Context, port int, dataDir string) error {
	if dataDir == "" {
		var err error
		dataDir, err = defaultDataDir()
		if err != nil {
			return err
		}
	}
	history, err := openHistory(ctx, dataDir)
	if err != nil {
		return err
	}
	defer history.db.Close()

	listener, err := listenLocal(port)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := history.recoverScansOnStartup(ctx); err != nil {
		return fmt.Errorf("recuperar ejecuciones anteriores: %w", err)
	}
	app := newApp(history, listener.Addr().String())
	defer app.scanner.shutdown()
	app.recovery = &browserRecovery{root: filepath.Join(filepath.Dir(history.path), "recuperaciones")}
	defer app.recovery.shutdown()
	server := localHTTPServer(app.handler())
	defer server.Close()
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(listener) }()
	fmt.Printf("CyberScanner %s\nAbre este enlace de sesión en tu navegador:\n%s\n\nHistorial: %s\nPulsa Ctrl+C para cerrar.\n", version, app.launchURL(), history.path)

	select {
	case err := <-finished:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
	return nil
}

func listenLocal(port int) (net.Listener, error) {
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("abrir el puerto local (puedes elegir otro con -port): %w", err)
	}
	return listener, nil
}

func localHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func defaultDataDir() (string, error) {
	if runtime.GOOS == "windows" {
		if path := os.Getenv("LOCALAPPDATA"); filepath.IsAbs(path) {
			return filepath.Join(path, "CyberScanner"), nil
		}
	} else if path := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(path) {
		return filepath.Join(path, "cyberscanner"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("localizar la carpeta de datos: %w", err)
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(home, "AppData", "Local", "CyberScanner"), nil
	}
	return filepath.Join(home, ".local", "share", "cyberscanner"), nil
}
