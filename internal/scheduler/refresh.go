package scheduler

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/source"
)

// refresher tracks when each throttled source last ran.
type refresher struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// ExitCode maps a summary to the check command's exit status:
// 0 nothing needs attention, 1 an item is expired or due within 7 days,
// 2 an operational problem (delivery failure, source failure, bad channel).
func (s Summary) ExitCode() int {
	switch {
	case s.Failed > 0 || s.SourceErrors > 0:
		return 2
	case s.Expired > 0 || s.Due7 > 0:
		return 1
	}
	return 0
}

// Refresh runs every source that is due and synchronises its items. A source
// that fails leaves its previous items untouched.
func (s *Scheduler) Refresh(ctx context.Context, force bool) (errs int) {
	for _, src := range s.Sources {
		if err := ctx.Err(); err != nil {
			return errs + 1
		}
		if !force && !s.due(src) {
			continue
		}
		if err := s.RefreshOne(ctx, src); err != nil {
			errs++
			s.Log.Error("source failed", "source", src.Name(), "err", err)
		}
	}
	return errs
}

func (s *Scheduler) due(src source.Source) bool {
	t, ok := src.(source.Throttled)
	if !ok {
		return true
	}
	s.ref.mu.Lock()
	defer s.ref.mu.Unlock()
	last, seen := s.ref.last[src.Name()]
	return !seen || s.Clock.Now().Sub(last) >= t.MinInterval()
}

// RefreshOne runs a single source now.
func (s *Scheduler) RefreshOne(ctx context.Context, src source.Source) error {
	res, err := src.Discover(ctx)
	if err != nil {
		return err
	}
	sr, err := s.Store.SyncSource(ctx, src.Name(), res.Items, res.Keep)
	if err != nil {
		return fmt.Errorf("sync %s: %w", src.Name(), err)
	}
	s.ref.mu.Lock()
	if s.ref.last == nil {
		s.ref.last = map[string]time.Time{}
	}
	s.ref.last[src.Name()] = s.Clock.Now()
	s.ref.mu.Unlock()
	s.Log.Info("source synced", "source", src.Name(), "added", sr.Added, "updated", sr.Updated, "removed", sr.Removed)
	return nil
}

// RefreshByName runs the named source now (used by "probe now" in the UI).
func (s *Scheduler) RefreshByName(ctx context.Context, name string) error {
	for _, src := range s.Sources {
		if src.Name() == name {
			return s.RefreshOne(ctx, src)
		}
	}
	return fmt.Errorf("source %q is not configured", name)
}
