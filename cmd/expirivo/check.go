package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/config"
	"github.com/Elanchezhiyan-P/expirivo/internal/engine"
	"github.com/Elanchezhiyan-P/expirivo/internal/entra"
	"github.com/Elanchezhiyan-P/expirivo/internal/inventory"
	"github.com/Elanchezhiyan-P/expirivo/internal/notify"
	"github.com/Elanchezhiyan-P/expirivo/internal/rdap"
	"github.com/Elanchezhiyan-P/expirivo/internal/scheduler"
	"github.com/Elanchezhiyan-P/expirivo/internal/secrets"
	"github.com/Elanchezhiyan-P/expirivo/internal/source"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
	"github.com/Elanchezhiyan-P/expirivo/internal/tlsprobe"
)

// buildSources assembles the configured discovery sources.
func buildSources(cfg config.Config, st *store.Store) ([]source.Source, error) {
	var out []source.Source
	if cfg.InventoryFile != "" {
		out = append(out, inventory.Source{Path: cfg.InventoryFile})
	}
	out = append(out,
		&tlsprobe.Source{Store: st, AllowPrivate: cfg.AllowPrivateTargets},
		&rdap.Source{Store: st, AllowPrivate: cfg.AllowPrivateTargets},
	)
	if cfg.EntraTenantID != "" {
		es := &entra.Source{TenantID: cfg.EntraTenantID, ClientID: cfg.EntraClientID, ClientSecret: cfg.EntraClientSecret}
		if err := es.Validate(); err != nil {
			return nil, err
		}
		out = append(out, es)
	}
	return out, nil
}

// runCheck loads configuration, refreshes all sources, evaluates every item
// once, sends due alerts and returns the exit code (see Summary.ExitCode).
func runCheck(ctx context.Context, args []string, out io.Writer) (int, error) {
	cfg, err := loadConfig("check", args)
	if err != nil {
		return 2, err
	}
	log := newLogger(cfg)
	key, err := secrets.LoadKey(cfg.MasterKey, cfg.MasterKeyFile)
	if err != nil {
		return 2, err
	}
	box, err := secrets.NewBox(key)
	if err != nil {
		return 2, err
	}
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return 2, err
	}
	defer func() { _ = st.Close() }()

	sources, err := buildSources(cfg, st)
	if err != nil {
		return 2, err
	}
	sched := &scheduler.Scheduler{
		Store: st, Box: box, Clock: engine.SystemClock(), Location: cfg.Location,
		Notify: notify.Options{AllowPrivateTargets: cfg.AllowPrivateTargets}, BaseURL: cfg.BaseURL,
		Log: log, Interval: cfg.SchedulerInterval, Sources: sources, ForceSources: true,
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	sum, err := sched.RunOnce(rctx)
	if err != nil {
		return 2, err
	}
	_, _ = fmt.Fprintf(out, "items=%d expired=%d due_within_7_days=%d alerts_sent=%d delivery_failures=%d source_errors=%d channels=%d\n",
		sum.Items, sum.Expired, sum.Due7, sum.Sent, sum.Failed, sum.SourceErrors, sum.Channels)
	if sum.Channels == 0 && sum.Items > 0 {
		_, _ = fmt.Fprintln(out, "warning: no enabled notification channel, nothing can be sent")
	}
	return sum.ExitCode(), nil
}
