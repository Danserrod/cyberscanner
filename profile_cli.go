package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"
)

type profileCLIOptions struct {
	List                 bool
	ExportID, OutputPath string
}

type profileListItem struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Revision   int64     `json:"revision"`
	ModifiedAt time.Time `json:"modified_at,omitzero"`
}

func (options *profileCLIOptions) register(flags *flag.FlagSet) {
	flags.BoolVar(&options.List, "list-profiles", false, "listar los perfiles guardados en JSON")
	flags.StringVar(&options.ExportID, "export-profile", "", "identificador del perfil que se exportará en JSON")
	flags.StringVar(&options.OutputPath, "profile-out", "", "archivo nuevo de destino para -export-profile")
}

func (options profileCLIOptions) requested() bool {
	return options.List || options.ExportID != "" || options.OutputPath != ""
}

func (options profileCLIOptions) write(ctx context.Context, output io.Writer, directory string) error {
	if options.List && options.ExportID != "" {
		return errors.New("Usa -list-profiles y -export-profile en comandos separados.")
	}
	if options.ExportID == "" && options.OutputPath != "" {
		return errors.New("Usa -profile-out junto con -export-profile.")
	}
	store, err := openHistoryReadOnly(ctx, directory)
	if err != nil {
		return err
	}
	defer store.db.Close()
	if options.List {
		profiles, err := store.profiles(ctx)
		if err != nil {
			return err
		}
		document := struct {
			SchemaVersion int               `json:"schema_version"`
			Profiles      []profileListItem `json:"profiles"`
		}{SchemaVersion: 1, Profiles: make([]profileListItem, 0, len(profiles))}
		for _, profile := range profiles {
			document.Profiles = append(document.Profiles, profileListItem{
				ID: profile.ID, Name: profile.Name, Revision: profile.Revision, ModifiedAt: profile.ModifiedAt.UTC(),
			})
		}
		return json.NewEncoder(output).Encode(document)
	}
	profile, err := store.profile(ctx, options.ExportID)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("El perfil elegido ya no está disponible en el historial.")
	}
	if err != nil {
		return err
	}
	data, err := encodeProfileDocument(profile)
	if err != nil {
		return err
	}
	return writeCLIExport(ctx, output, options.OutputPath, data)
}
