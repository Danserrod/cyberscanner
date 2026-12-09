package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
)

func writeCLIExport(ctx context.Context, output io.Writer, path string, data []byte) error {
	return writeCLIOutput(ctx, output, path, func(destination io.Writer) error {
		_, err := destination.Write(data)
		return err
	})
}

func writeCLIJSON(ctx context.Context, output io.Writer, path string, data any) error {
	return writeCLIOutput(ctx, output, path, func(destination io.Writer) error {
		return json.NewEncoder(destination).Encode(data)
	})
}

func writeCLIOutput(ctx context.Context, output io.Writer, path string, write func(io.Writer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if path == "" {
		return write(output)
	}
	return writeNewExportFile(ctx, path, write)
}

func checkExportDestination(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return &os.PathError{Op: "crear exportación", Path: path, Err: os.ErrExist}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeNewExportFile(ctx context.Context, destination string, write func(io.Writer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkExportDestination(destination); err != nil {
		return err
	}
	pending, err := os.CreateTemp(filepath.Dir(destination), "cyberscanner-export-*.pendiente")
	if err != nil {
		return err
	}
	defer func() {
		pending.Close()
		if err := removeBackupFile(pending.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("CyberScanner: retirar la exportación pendiente: %v", err)
		}
	}()
	if err := write(pending); err != nil {
		return err
	}
	if err := errors.Join(pending.Sync(), pending.Close()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := installNewBackupFile(pending.Name(), destination); err != nil {
		return fmt.Errorf("guardar la exportación: %w", err)
	}
	return nil
}
