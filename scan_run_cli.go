package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
)

type scanRunCLIOptions struct {
	List, CSV                              bool
	Target, State, Profile, From, To, Page string
}

func (options scanRunCLIOptions) requested() bool {
	return options.List || options.CSV || options.Target != "" || options.State != "" || options.Profile != "" ||
		options.From != "" || options.To != "" || options.Page != ""
}

func (options scanRunCLIOptions) write(ctx context.Context, output io.Writer, directory string) error {
	if !options.List {
		return errors.New("Usa los filtros de ejecuciones junto con -list-runs.")
	}
	filter, err := readScanRunFilter(url.Values{
		"objetivo": {options.Target}, "estado": {options.State}, "perfil": {options.Profile},
		"desde": {options.From}, "hasta": {options.To},
	})
	if err != nil {
		return err
	}
	page, err := readHistoryPage(options.Page)
	if err != nil {
		return err
	}
	store, err := openHistoryReadOnly(ctx, directory)
	if err != nil {
		return err
	}
	defer store.db.Close()
	if options.CSV {
		if options.Page == "" {
			page = 0
		}
		data, err := store.scanRunsCSV(ctx, filter, page)
		if err != nil {
			return err
		}
		_, err = output.Write(data)
		return err
	}
	list, err := store.scanRuns(ctx, filter, page)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(list.document())
}
