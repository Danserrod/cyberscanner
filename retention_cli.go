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
	BySize, CSV                    bool
}

func (options *retentionCLIOptions) register(flags *flag.FlagSet) {
	flags.StringVar(&options.Days, "retention-days", "", "generar una vista previa de caducidad en JSON para esta antigüedad en días")
	flags.StringVar(&options.Compare, "retention-compare", "", "comparar los totales de caducidad con esta antigüedad en días")
	flags.StringVar(&options.Cutoff, "retention-cutoff", "", "conservar una fecha de corte UTC de la vista previa (AAAA-MM-DD)")
	flags.StringVar(&options.Exclude, "retention-exclude", "", "conservar identificadores de informes o ejecuciones separados por comas")
	flags.BoolVar(&options.BySize, "retention-sort-size", false, "ordenar los registros de caducidad por tamaño")
	flags.BoolVar(&options.CSV, "retention-csv", false, "exportar la vista previa de caducidad en CSV")
	flags.StringVar(&options.ArchiveDir, "retention-archive", "", "guardar los registros seleccionados y su SHA-256 en una carpeta nueva")
	flags.StringVar(&options.ArchiveKey, "retention-key", "", "valor archive_key de la vista previa para -retention-archive")
}

func (options retentionCLIOptions) requested() bool {
	return options.Days != "" || options.Compare != "" || options.Cutoff != "" || options.Exclude != "" || options.BySize || options.CSV ||
		options.ArchiveDir != "" || options.ArchiveKey != ""
}

func (options retentionCLIOptions) write(ctx context.Context, output io.Writer, directory string) error {
	if options.ArchiveDir == "" && options.ArchiveKey != "" {
		return errors.New("Usa -retention-key junto con -retention-archive.")
	}
	var key string
	if options.ArchiveDir != "" {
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
	if options.ArchiveDir == "" {
		return store.writeRetentionDocument(ctx, output, selection, options.CSV)
	}
	details, err := saveHistoryBackup(ctx, options.ArchiveDir, func(pending string) error {
		work, err := os.MkdirTemp(filepath.Dir(pending), "seleccion-")
		if err != nil {
			return err
		}
		defer removeRetentionArchiveDirectory(work)
		snapshot, err := store.retentionArchive(ctx, work, selection, key)
		if err != nil {
			return err
		}
		return os.Rename(snapshot, pending)
	})
	if errors.Is(err, context.Canceled) {
		return errors.New("Copia cancelada.")
	}
	if historyStorageFull(err) {
		return errors.New("No hay espacio suficiente en el destino para guardar la copia.")
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(output, "Copia guardada en %s.\nSHA-256 %s\n", options.ArchiveDir, details.SHA256)
	return err
}
