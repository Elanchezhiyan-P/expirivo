// Package inventory reads a declarative YAML inventory file. Its items are
// read-only in the UI; the file is the source of truth.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/source"
)

type file struct {
	Items []entry `yaml:"items"`
}

type entry struct {
	ID          string   `yaml:"id"`
	Name        string   `yaml:"name"`
	Type        string   `yaml:"type"`
	Owner       string   `yaml:"owner"`
	Tags        []string `yaml:"tags"`
	Expires     string   `yaml:"expires"`
	Notes       string   `yaml:"notes"`
	RenewalLink string   `yaml:"renewal_link"`
	Thresholds  []int    `yaml:"thresholds"`
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,100}$`)

// Source implements source.Source for an inventory file.
type Source struct{ Path string }

// Name implements source.Source.
func (Source) Name() string { return model.SourceInventory }

// Discover implements source.Source. Any validation error rejects the whole
// file so a typo never silently drops items.
func (s Source) Discover(_ context.Context) (source.Result, error) {
	items, err := Load(s.Path)
	return source.Result{Items: items}, err
}

// Load parses and validates the inventory at path.
func Load(path string) ([]model.Discovered, error) {
	data, err := os.ReadFile(path) //nolint:gosec // operator supplied path
	if err != nil {
		return nil, fmt.Errorf("read inventory: %w", err)
	}
	return Parse(data)
}

// Parse validates inventory YAML.
func Parse(data []byte) ([]model.Discovered, error) {
	var f file
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse inventory: %w", err)
	}
	var errs []error
	seen := map[string]bool{}
	out := make([]model.Discovered, 0, len(f.Items))
	for i, e := range f.Items {
		label := fmt.Sprintf("item %d", i+1)
		if e.ID != "" {
			label += fmt.Sprintf(" (%s)", e.ID)
		}
		bad := func(msg string) { errs = append(errs, fmt.Errorf("%s: %s", label, msg)) }
		e.ID, e.Name = strings.TrimSpace(e.ID), strings.TrimSpace(e.Name)
		if !idRE.MatchString(e.ID) {
			bad("id is required: 1-100 characters from A-Z a-z 0-9 . _ : / -")
		} else if seen[e.ID] {
			bad("duplicate id")
		}
		seen[e.ID] = true
		if e.Name == "" || len(e.Name) > 200 {
			bad("name is required (max 200 characters)")
		}
		if !model.ValidType(e.Type) {
			bad("type must be one of " + strings.Join(model.ItemTypes, ", "))
		}
		d, derr := time.Parse(model.DateLayout, strings.TrimSpace(e.Expires))
		if derr != nil {
			bad("expires must be a date as YYYY-MM-DD")
		}
		if e.RenewalLink != "" {
			if u, uerr := url.Parse(e.RenewalLink); uerr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				bad("renewal_link must be an http(s) URL")
			}
		}
		for _, t := range e.Thresholds {
			if t < 1 || t > 365 {
				bad("thresholds must be whole days between 1 and 365")
				break
			}
		}
		if len(e.Tags) > 20 || len(e.Notes) > 2000 || len(e.Owner) > 100 {
			bad("too many tags (20), notes longer than 2000 or owner longer than 100 characters")
		}
		thr, _ := model.ParseThresholds(model.FormatThresholds(e.Thresholds))
		out = append(out, model.Discovered{
			ExternalID: e.ID, Name: e.Name, Type: e.Type, Owner: strings.TrimSpace(e.Owner),
			Tags: e.Tags, ExpiryDate: d, Notes: e.Notes, RenewalLink: e.RenewalLink, Thresholds: thr,
		})
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}
