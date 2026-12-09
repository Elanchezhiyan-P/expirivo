package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
)

// SyncResult counts what SyncSource changed.
type SyncResult struct{ Added, Updated, Removed int }

// SyncSource makes the items of one source match found (plus keep, ids whose
// lookup failed and must not be deleted). Items are matched by
// external id, so ids (and therefore alert history) are preserved across
// runs. Items of the source that are no longer reported are removed.
func (s *Store) SyncSource(ctx context.Context, source string, found []model.Discovered, keep []string) (SyncResult, error) {
	var res SyncResult
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()

	existing := map[string]int64{}
	rows, err := tx.QueryContext(ctx, `SELECT external_id, id FROM items WHERE source = ?`, source)
	if err != nil {
		return res, err
	}
	for rows.Next() {
		var ext string
		var id int64
		if err := rows.Scan(&ext, &id); err != nil {
			_ = rows.Close()
			return res, err
		}
		existing[ext] = id
	}
	if err := rows.Close(); err != nil {
		return res, err
	}

	now := s.now().Unix()
	seen := map[string]bool{}
	for _, k := range keep {
		seen[k] = true // known items whose lookup failed this time are retained
	}
	added := map[string]bool{}
	for _, d := range found {
		if d.ExternalID == "" || added[d.ExternalID] {
			continue
		}
		added[d.ExternalID], seen[d.ExternalID] = true, true
		thr := model.FormatThresholds(d.Thresholds)
		exp := d.ExpiryDate.Format(model.DateLayout)
		if id, ok := existing[d.ExternalID]; ok {
			if _, err := tx.ExecContext(ctx,
				`UPDATE items SET name = ?, type = ?, owner = ?, expiry_date = ?, notes = ?, renewal_link = ?,
				        thresholds = ?, updated_at = ? WHERE id = ?`,
				d.Name, d.Type, d.Owner, exp, d.Notes, d.RenewalLink, thr, now, id); err != nil {
				return res, err
			}
			if err := replaceTags(ctx, tx, id, d.Tags); err != nil {
				return res, err
			}
			res.Updated++
			continue
		}
		r, err := tx.ExecContext(ctx,
			`INSERT INTO items (name, type, owner, expiry_date, source, external_id, notes, renewal_link, thresholds, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.Name, d.Type, d.Owner, exp, source, d.ExternalID, d.Notes, d.RenewalLink, thr, now, now)
		if err != nil {
			return res, err
		}
		id, _ := r.LastInsertId()
		if err := replaceTags(ctx, tx, id, d.Tags); err != nil {
			return res, err
		}
		res.Added++
	}
	for ext, id := range existing {
		if seen[ext] {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM items WHERE id = ?`, id); err != nil {
			return res, err
		}
		res.Removed++
	}
	return res, tx.Commit()
}

// ---- targets ----

const targetCols = `id, kind, value, owner, tags, last_checked, last_error, created_at`

func scanTarget(sc interface{ Scan(...any) error }) (*model.Target, error) {
	var t model.Target
	var tags string
	var checked, created int64
	if err := sc.Scan(&t.ID, &t.Kind, &t.Value, &t.Owner, &tags, &checked, &t.LastError, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if tags != "" {
		t.Tags = strings.Split(tags, ",")
	}
	if checked > 0 {
		t.LastChecked = time.Unix(checked, 0).UTC()
	}
	t.CreatedAt = time.Unix(created, 0).UTC()
	return &t, nil
}

// CreateTarget inserts a target. Returns ErrConflict on a duplicate.
func (s *Store) CreateTarget(ctx context.Context, t *model.Target) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO targets (kind, value, owner, tags, created_at) VALUES (?, ?, ?, ?, ?)`,
		t.Kind, t.Value, t.Owner, strings.Join(NormalizeTags(t.Tags), ","), s.now().Unix())
	if err != nil {
		if isUnique(err) {
			return ErrConflict
		}
		return err
	}
	t.ID, _ = res.LastInsertId()
	return nil
}

// ListTargets returns targets of a kind, ordered by value.
func (s *Store) ListTargets(ctx context.Context, kind string) ([]*model.Target, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+targetCols+` FROM targets WHERE kind = ? ORDER BY value`, kind)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*model.Target
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CountTargets returns the number of targets of a kind.
func (s *Store) CountTargets(ctx context.Context, kind string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM targets WHERE kind = ?`, kind).Scan(&n)
	return n, err
}

// DeleteTarget removes a target.
func (s *Store) DeleteTarget(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM targets WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RecordTargetResult stores the outcome of the latest lookup for a target.
func (s *Store) RecordTargetResult(ctx context.Context, id int64, errMsg string) error {
	if len(errMsg) > 300 {
		errMsg = errMsg[:300]
	}
	_, err := s.db.ExecContext(ctx, `UPDATE targets SET last_checked = ?, last_error = ? WHERE id = ?`,
		s.now().Unix(), errMsg, id)
	return err
}
