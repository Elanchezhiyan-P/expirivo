package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
)

const channelCols = `id, name, kind, config, secret_enc, enabled, created_at`

func scanChannel(sc interface{ Scan(...any) error }) (*model.Channel, error) {
	var c model.Channel
	var cfg string
	var en int
	var created int64
	if err := sc.Scan(&c.ID, &c.Name, &c.Kind, &cfg, &c.SecretEnc, &en, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	c.Config = map[string]string{}
	_ = json.Unmarshal([]byte(cfg), &c.Config)
	c.Enabled = en != 0
	c.CreatedAt = time.Unix(created, 0).UTC()
	return &c, nil
}

// CreateChannel inserts a channel. Returns ErrConflict on a duplicate name.
func (s *Store) CreateChannel(ctx context.Context, c *model.Channel) error {
	cfg, _ := json.Marshal(c.Config)
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO channels (name, kind, config, secret_enc, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		c.Name, c.Kind, string(cfg), c.SecretEnc, boolInt(c.Enabled), s.now().Unix())
	if err != nil {
		if isUnique(err) {
			return ErrConflict
		}
		return err
	}
	c.ID, _ = res.LastInsertId()
	return nil
}

// UpdateChannel rewrites a channel. The caller decides whether SecretEnc changes.
func (s *Store) UpdateChannel(ctx context.Context, c *model.Channel) error {
	cfg, _ := json.Marshal(c.Config)
	res, err := s.db.ExecContext(ctx,
		`UPDATE channels SET name = ?, kind = ?, config = ?, secret_enc = ?, enabled = ? WHERE id = ?`,
		c.Name, c.Kind, string(cfg), c.SecretEnc, boolInt(c.Enabled), c.ID)
	if err != nil {
		if isUnique(err) {
			return ErrConflict
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetChannel loads a channel by id.
func (s *Store) GetChannel(ctx context.Context, id int64) (*model.Channel, error) {
	return scanChannel(s.db.QueryRowContext(ctx, `SELECT `+channelCols+` FROM channels WHERE id = ?`, id))
}

// ListChannels returns all channels; enabledOnly filters disabled ones out.
func (s *Store) ListChannels(ctx context.Context, enabledOnly bool) ([]*model.Channel, error) {
	q := `SELECT ` + channelCols + ` FROM channels`
	if enabledOnly {
		q += ` WHERE enabled = 1`
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*model.Channel
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteChannel removes a channel and its alert records.
func (s *Store) DeleteChannel(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM channels WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AlertState returns the recorded status for a key, or "" when none exists.
func (s *Store) AlertState(ctx context.Context, itemID int64, threshold int, expiry time.Time, channelID int64) (string, error) {
	var st string
	err := s.db.QueryRowContext(ctx,
		`SELECT status FROM alerts WHERE item_id = ? AND threshold = ? AND expiry_date = ? AND channel_id = ?`,
		itemID, threshold, expiry.Format(model.DateLayout), channelID).Scan(&st)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return st, err
}

// RecordAlert stores the outcome of a delivery attempt. A failed row is
// overwritten by a later retry; a sent row is never downgraded.
func (s *Store) RecordAlert(ctx context.Context, a *model.Alert) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO alerts (item_id, threshold, expiry_date, channel_id, status, error, attempts, sent_at)
		 VALUES (?, ?, ?, ?, ?, ?, 1, ?)
		 ON CONFLICT(item_id, threshold, expiry_date, channel_id) DO UPDATE SET
		   status = excluded.status, error = excluded.error, attempts = alerts.attempts + 1, sent_at = excluded.sent_at
		 WHERE alerts.status <> 'sent'`,
		a.ItemID, a.Threshold, a.ExpiryDate.Format(model.DateLayout), a.ChannelID, a.Status, a.Error, s.now().Unix())
	return err
}

// ListAlerts returns the alert history of an item, newest first.
func (s *Store) ListAlerts(ctx context.Context, itemID int64) ([]*model.Alert, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT a.id, a.item_id, a.threshold, a.expiry_date, a.channel_id, c.name, a.status, a.error, a.attempts, a.sent_at
		   FROM alerts a JOIN channels c ON c.id = a.channel_id
		  WHERE a.item_id = ? ORDER BY a.sent_at DESC, a.id DESC`, itemID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*model.Alert
	for rows.Next() {
		var a model.Alert
		var exp string
		var sent int64
		if err := rows.Scan(&a.ID, &a.ItemID, &a.Threshold, &exp, &a.ChannelID, &a.ChannelName, &a.Status, &a.Error, &a.Attempts, &sent); err != nil {
			return nil, err
		}
		a.ExpiryDate, _ = time.Parse(model.DateLayout, exp)
		a.SentAt = time.Unix(sent, 0).UTC()
		out = append(out, &a)
	}
	return out, rows.Err()
}
