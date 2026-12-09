// Package scheduler evaluates items and sends due alerts. The same RunOnce is
// used by the in-process loop in serve mode and by the check command.
package scheduler

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/engine"
	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/notify"
	"github.com/Elanchezhiyan-P/expirivo/internal/secrets"
	"github.com/Elanchezhiyan-P/expirivo/internal/source"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
)

// SettingDefaultThresholds is the settings key holding the default thresholds.
const SettingDefaultThresholds = "default_thresholds"

// Scheduler wires the store, engine and notifiers together.
type Scheduler struct {
	Store    *store.Store
	Box      *secrets.Box
	Clock    engine.Clock
	Location *time.Location
	Notify   notify.Options
	BaseURL  string
	Log      *slog.Logger
	Interval time.Duration

	// Sources are refreshed before each evaluation. ForceSources ignores their
	// throttling (check mode).
	Sources      []source.Source
	ForceSources bool
	ref          refresher
}

// Summary describes one evaluation pass.
type Summary struct {
	Items    int
	Expired  int
	Due7     int
	Sent     int
	Failed   int
	Channels int
	// SourceErrors counts sources that failed to refresh.
	SourceErrors int
}

// DefaultThresholds loads the configured default thresholds.
func DefaultThresholds(ctx context.Context, s *store.Store) []int {
	v, err := s.GetSetting(ctx, SettingDefaultThresholds, "")
	if err != nil {
		return model.DefaultThresholds
	}
	t, err := model.ParseThresholds(v)
	if err != nil || len(t) == 0 {
		return model.DefaultThresholds
	}
	return t
}

// Run evaluates immediately and then every Interval until ctx is cancelled.
func (s *Scheduler) Run(ctx context.Context) {
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	for {
		s.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Scheduler) tick(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	sum, err := s.RunOnce(rctx)
	if err != nil {
		s.Log.Error("evaluation failed", "err", err)
		return
	}
	s.Log.Info("evaluation complete", "items", sum.Items, "expired", sum.Expired,
		"due7", sum.Due7, "sent", sum.Sent, "failed", sum.Failed)
	if err := s.Store.PurgeExpiredSessions(rctx); err != nil {
		s.Log.Warn("session purge failed", "err", err)
	}
}

// RunOnce evaluates every item once and sends each due alert that has not been
// delivered yet for its (item, threshold, expiry date, channel) key.
func (s *Scheduler) RunOnce(ctx context.Context) (Summary, error) {
	var sum Summary
	sum.SourceErrors = s.Refresh(ctx, s.ForceSources)
	items, err := s.Store.AllItems(ctx)
	if err != nil {
		return sum, fmt.Errorf("load items: %w", err)
	}
	channels, err := s.Store.ListChannels(ctx, true)
	if err != nil {
		return sum, fmt.Errorf("load channels: %w", err)
	}
	type built struct {
		ch *model.Channel
		n  notify.Notifier
	}
	var targets []built
	for _, c := range channels {
		n, err := notify.Build(c, s.Box, s.Notify)
		if err != nil {
			s.Log.Error("channel unusable", "channel", c.Name, "err", err)
			sum.Failed++
			continue
		}
		targets = append(targets, built{c, n})
	}
	sum.Channels = len(targets)
	defaults := DefaultThresholds(ctx, s.Store)
	today := engine.Today(s.Clock.Now(), s.Location)
	sum.Items = len(items)

	for _, it := range items {
		res := engine.Evaluate(it.ExpiryDate, today, engine.EffectiveThresholds(it.Thresholds, defaults))
		switch res.Status {
		case engine.StatusExpired:
			sum.Expired++
		case engine.StatusDue7:
			sum.Due7++
		}
		if !res.HasDue {
			continue
		}
		for _, t := range targets {
			if err := ctx.Err(); err != nil {
				return sum, err
			}
			state, err := s.Store.AlertState(ctx, it.ID, res.Threshold, it.ExpiryDate, t.ch.ID)
			if err != nil {
				return sum, err
			}
			if state == model.AlertSent {
				continue
			}
			msg := BuildMessage(it, res, s.BaseURL)
			sendErr := t.n.Send(ctx, msg)
			a := &model.Alert{ItemID: it.ID, Threshold: res.Threshold, ExpiryDate: it.ExpiryDate,
				ChannelID: t.ch.ID, Status: model.AlertSent}
			if sendErr != nil {
				a.Status, a.Error = model.AlertFailed, truncate(sendErr.Error(), 300)
				sum.Failed++
				s.Log.Warn("alert delivery failed", "item", it.ID, "channel", t.ch.Name, "err", sendErr)
			} else {
				sum.Sent++
			}
			if err := s.Store.RecordAlert(ctx, a); err != nil {
				return sum, fmt.Errorf("record alert: %w", err)
			}
		}
	}
	return sum, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// BuildMessage renders the alert text for an item.
func BuildMessage(it *model.Item, res engine.Result, baseURL string) notify.Message {
	var subject, when string
	switch {
	case res.Days < 0:
		subject = fmt.Sprintf("[Expirivo] %s expired %d day(s) ago", it.Name, -res.Days)
		when = fmt.Sprintf("EXPIRED %d day(s) ago", -res.Days)
	case res.Days == 0:
		subject = fmt.Sprintf("[Expirivo] %s expires today", it.Name)
		when = "expires today"
	default:
		subject = fmt.Sprintf("[Expirivo] %s expires in %d day(s)", it.Name, res.Days)
		when = fmt.Sprintf("expires in %d day(s)", res.Days)
	}
	link := ""
	if baseURL != "" {
		link = fmt.Sprintf("%s/items/%d", baseURL, it.ID)
	}
	body := fmt.Sprintf("%s (%s) %s on %s.\nOwner: %s\n", it.Name, model.TypeLabel(it.Type), when,
		it.ExpiryDate.Format(model.DateLayout), orDash(it.Owner))
	if it.RenewalLink != "" {
		body += "Renewal: " + it.RenewalLink + "\n"
	}
	if link != "" {
		body += "Details: " + link + "\n"
	}
	return notify.Message{
		Subject: subject, Body: body, ItemID: it.ID, ItemName: it.Name, ItemType: it.Type, Owner: it.Owner,
		ExpiryDate: it.ExpiryDate.Format(model.DateLayout), DaysLeft: res.Days, Threshold: res.Threshold,
		Expired: res.Days < 0, Link: link,
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
