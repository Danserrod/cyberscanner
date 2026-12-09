package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestExportInstallsOnlyACompleteFile(t *testing.T) {
	t.Parallel()
	ctx, directory := t.Context(), t.TempDir()
	path := filepath.Join(directory, "resultado.csv")
	writeError := errors.New("escritura ficticia interrumpida")
	err := writeNewExportFile(ctx, path, func(output io.Writer) error {
		if _, err := io.WriteString(output, "fila parcial"); err != nil {
			return err
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("el destino apareció antes de completar la escritura: %v", err)
		}
		return writeError
	})
	if !errors.Is(err, writeError) {
		t.Fatalf("se perdió el fallo de escritura: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	err = writeNewExportFile(canceled, path, func(output io.Writer) error {
		_, err := io.WriteString(output, "fila cancelada")
		cancel()
		return err
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("la exportación cancelada devolvió %v", err)
	}
	if files, err := os.ReadDir(directory); err != nil || len(files) != 0 {
		t.Fatalf("se quedaron archivos después del rechazo: %v (%v)", files, err)
	}

	err = writeNewExportFile(ctx, path, func(output io.Writer) error {
		if _, err := io.WriteString(output, "exportación desplazada"); err != nil {
			return err
		}
		return os.WriteFile(path, []byte("archivo de otra operación"), 0o600)
	})
	if err == nil {
		t.Fatal("se reemplazó el archivo de la otra operación")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "archivo de otra operación" {
		t.Fatalf("se perdió el archivo de la otra operación: %q (%v)", data, err)
	}
	path = filepath.Join(directory, "archivo nuevo.csv")
	if err := writeCLIExport(ctx, io.Discard, path, []byte("fila completa")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "fila completa" {
		t.Fatalf("se perdió la exportación completa: %q (%v)", data, err)
	}
	if files, err := os.ReadDir(directory); err != nil || len(files) != 2 {
		t.Fatalf("se quedaron archivos pendientes: %v (%v)", files, err)
	}
}
