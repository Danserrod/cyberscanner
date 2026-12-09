package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/url"
)

type scanRunCLIOptions struct {
	List, CSV                              bool
	Target, State, Profile, From, To, Page string
	OutputPath                             string
}

func (options scanRunCLIOptions) requested() bool {
	return options.List || options.CSV || options.Target != "" || options.State != "" || options.Profile != "" ||
		options.From != "" || options.To != "" || options.Page != "" || options.OutputPath != ""
}

func (options scanRunCLIOptions) write(ctx context.Context, output io.Writer, directory string) error {
	if !options.List {
		if options.OutputPath != "" {
			return errors.New("Usa -run-out junto con -list-runs.")
		}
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
		if options.OutputPath != "" {
			return writeNewExportFile(ctx, options.OutputPath, func(destination io.Writer) error {
				buffer := bufio.NewWriterSize(destination, 64*1024)
				if err := store.writeScanRunsCSV(ctx, buffer, filter, page); err != nil {
					return err
				}
				return buffer.Flush()
			})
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
	return writeCLIJSON(ctx, output, options.OutputPath, list.document())
}
