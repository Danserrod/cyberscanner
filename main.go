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
	port := flag.Int("port", 8080, "puerto local; 0 elige uno libre")
	dataDir := flag.String("data-dir", "", "carpeta del historial (por defecto, datos locales del usuario)")
	restore := flag.String("restore", "", "abrir una copia del historial en la carpeta nueva indicada con -data-dir")
	showVersion := flag.Bool("version", false, "mostrar la versión y salir")
	flag.Parse()
	if *showVersion {
		fmt.Println("CyberScanner", version)
		return
	}
	if *restore != "" {
		if err := restoreHistory(context.Background(), *restore, *dataDir); err != nil {
			log.Fatal(err)
		}
	}
	if err := run(*port, *dataDir); err != nil {
		log.Fatal(err)
	}
}

func run(port int, dataDir string) error {
	if dataDir == "" {
		var err error
		dataDir, err = defaultDataDir()
		if err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	history, err := openHistory(ctx, dataDir)
	if err != nil {
		return err
	}
	defer history.db.Close()

	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("abrir el puerto local (puedes elegir otro con -port): %w", err)
	}
	defer listener.Close()
	if err := history.recoverScansOnStartup(ctx); err != nil {
		return fmt.Errorf("recuperar ejecuciones anteriores: %w", err)
	}
	app := newApp(history, listener.Addr().String())
	defer app.scanner.shutdown()
	server := &http.Server{
		Handler:           app.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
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
