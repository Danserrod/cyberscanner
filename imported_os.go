package main

import (
	"slices"
	"strconv"
	"strings"
)

type nmapOSMatch struct {
	Name     string `xml:"name,attr"`
	Accuracy string `xml:"accuracy,attr"`
}

type operatingSystemEstimate struct {
	Name     string `json:"name"`
	Accuracy int    `json:"accuracy_percent"`
}

func (inv *inventory) applyImportedOperatingSystems(enabled bool) bool {
	found := false
	for index := range inv.Hosts {
		record := &inv.Hosts[index]
		if enabled {
			record.OperatingSystems = operatingSystemEstimates(record.OSMatches)
			found = found || len(record.OperatingSystems) != 0
		}
		record.OSMatches = nil
	}
	return found
}

func operatingSystemEstimates(matches []nmapOSMatch) []operatingSystemEstimate {
	var estimates []operatingSystemEstimate
	for _, match := range matches {
		name := strings.TrimSpace(match.Name)
		accuracy, err := strconv.Atoi(strings.TrimSpace(match.Accuracy))
		if name == "" || err != nil || accuracy < 0 || accuracy > 100 {
			continue
		}
		estimates = append(estimates, operatingSystemEstimate{Name: strings.Join(strings.Fields(name), " "), Accuracy: accuracy})
	}
	slices.SortStableFunc(estimates, func(left, right operatingSystemEstimate) int { return right.Accuracy - left.Accuracy })
	seen := make(map[string]struct{}, len(estimates))
	return slices.DeleteFunc(estimates, func(estimate operatingSystemEstimate) bool {
		_, duplicate := seen[estimate.Name]
		seen[estimate.Name] = struct{}{}
		return duplicate
	})
}
