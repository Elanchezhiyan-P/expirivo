// Package source defines pluggable item discovery.
package source

import (
	"context"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
)

// Result is what a Source found in one run.
type Result struct {
	Items []model.Discovered
	// Keep lists external ids that could not be looked up this time (for
	// example a TLS endpoint that is briefly down). Their existing items are
	// retained instead of being deleted.
	Keep []string
}

// Source discovers items. Name must equal the item source constant it owns
// (for example model.SourceTLSProbe); items of that source are read-only in
// the UI and are replaced by each successful run.
type Source interface {
	Name() string
	Discover(ctx context.Context) (Result, error)
}

// Throttled is implemented by sources that should not run on every
// scheduler tick (they call remote services).
type Throttled interface {
	MinInterval() time.Duration
}
