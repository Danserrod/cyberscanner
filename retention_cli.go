package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

type retentionCLIOptions struct {
	Days, Compare, Cutoff, Exclude string
	ArchiveDir, ArchiveKey         string
	ArchiveZip, OutputPath         string
	BySize, CSV                    bool
}

func (options *retentionCLIOptions) register(flags *flag.FlagSet) {
	flags.StringVar(&options.Days, "retention-days", "", "generar una vista previa de caducidad en JSON para esta antigüedad en días")
	flags.StringVar(&options.Compare, "retention-compare", "", "comparar los totales de caducidad con esta antigüedad en días")
	flags.StringVar(&options.Cutoff, "retention-cutoff", "", "conservar una fecha de corte UTC de la vista previa (AAAA-MM-DD)")
	flags.StringVar(&options.Exclude, "retention-exclude", "", "conservar identificadores de informes o ejecuciones separados por comas")
	flags.BoolVar(&options.BySize, "retention-sort-size", false, "ordenar los registros de caducidad por tamaño")
	flags.BoolVar(&options.CSV, "retention-csv", false, "exportar la vista previa de caducidad en CSV")
	flags.StringVar(&options.OutputPath, "retention-out", "", "archivo nuevo para guardar la vista previa con -retention-days")
	flags.StringVar(&options.ArchiveDir, "retention-archive", "", "guardar los registros seleccionados y su SHA-256 en una carpeta nueva")
	flags.StringVar(&options.ArchiveZip, "retention-zip", "", "guardar la selección revisada en un archivo ZIP nuevo")
	flags.StringVar(&options.ArchiveKey, "retention-key", "", "valor archive_key de la vista previa para -retention-archive o -retention-zip")
}

func (options retentionCLIOptions) requested() bool {
	return options.Days != "" || options.Compare != "" || options.Cutoff != "" || options.Exclude != "" || options.BySize || options.CSV ||
		options.ArchiveDir != "" || options.ArchiveZip != "" || options.ArchiveKey != "" || options.OutputPath != ""
}

func (options retentionCLIOptions) write(ctx context.Context, output io.Writer, directory string) error {
	if options.ArchiveDir != "" && options.ArchiveZip != "" {
		return errors.New("Elige -retention-archive o -retention-zip para guardar la selección.")
	}
	archiving := options.ArchiveDir != "" || options.ArchiveZip != ""
	if options.OutputPath != "" && (archiving || options.Days == "") {
		return errors.New("Usa -retention-out para guardar una vista previa con -retention-days.")
	}
	if !archiving && options.ArchiveKey != "" {
		return errors.New("Usa -retention-key junto con -retention-archive o -retention-zip.")
	}
	var key string
	if archiving {
		if options.Cutoff == "" || options.Compare != "" || options.BySize || options.CSV {
			return errors.New("Para archivar indica los días, el corte y la clave de la vista previa. Usa los modificadores de comparación y orden en la consulta.")
		}
		var err error
		key, err = readRetentionArchiveKey(options.ArchiveKey)
		if err != nil {
			return err
		}
	}
	query := url.Values{"antiguedad": {options.Days}, "comparar": {options.Compare}, "corte": {options.Cutoff}, "conservar": {options.Exclude}}
	if options.BySize {
		query.Set("orden", "tamano")
	}
	selection, err := readRetentionSelection(query, time.Now())
	if err != nil {
		return err
	}
	store, err := openHistoryReadOnly(ctx, directory)
	if err != nil {
		return err
	}
	defer store.db.Close()
	if !archiving {
		return writeCLIOutput(ctx, output, options.OutputPath, func(destination io.Writer) error {
			return store.writeRetentionDocument(ctx, destination, selection, options.CSV)
		})
	}
	snapshot := func(directory string) (string, func(), error) {
		work, err := os.MkdirTemp(directory, "seleccion-")
		if err != nil {
			return "", nil, err
		}
		cleanup := func() { removeRetentionArchiveDirectory(work) }
		prepared, err := store.retentionArchive(ctx, work, selection, key)
		if err != nil {
			cleanup()
			return "", nil, err
		}
		return prepared, cleanup, nil
	}
	if options.ArchiveZip != "" {
		if err := writeHistoryBackupZipFile(ctx, options.ArchiveZip, snapshot); err != nil {
			return retentionArchiveCLIError(err)
		}
		_, err := fmt.Fprintf(output, "Copia guardada en %s.\n", options.ArchiveZip)
		return err
	}
	details, err := saveHistoryBackup(ctx, options.ArchiveDir, func(pending string) error {
		prepared, cleanup, err := snapshot(filepath.Dir(pending))
		if err != nil {
			return err
		}
		defer cleanup()
		return os.Rename(prepared, pending)
	})
	if err != nil {
		return retentionArchiveCLIError(err)
	}
	_, err = fmt.Fprintf(output, "Copia guardada en %s.\nSHA-256 %s\n", options.ArchiveDir, details.SHA256)
	return err
}

func retentionArchiveCLIError(err error) error {
	if errors.Is(err, context.Canceled) {
		return errors.New("Copia cancelada.")
	}
	if historyStorageFull(err) {
		return errors.New("No hay espacio suficiente en el destino para guardar la copia.")
	}
	return err
}
