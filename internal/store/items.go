package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/engine"
	"github.com/Elanchezhiyan-P/expirivo/internal/model"
)

const itemCols = `id, name, type, owner, expiry_date, source, external_id, notes, renewal_link, thresholds, created_at, updated_at`

func scanItem(sc interface{ Scan(...any) error }) (*model.Item, error) {
	var it model.Item
	var expiry, thr string
	var created, updated int64
	if err := sc.Scan(&it.ID, &it.Name, &it.Type, &it.Owner, &expiry, &it.Source, &it.ExternalID, &it.Notes,
		&it.RenewalLink, &thr, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	d, err := time.Parse(model.DateLayout, expiry)
	if err != nil {
		return nil, err
	}
	it.ExpiryDate = d
	it.Thresholds, _ = model.ParseThresholds(thr)
	it.CreatedAt = time.Unix(created, 0).UTC()
	it.UpdatedAt = time.Unix(updated, 0).UTC()
	return &it, nil
}

// NormalizeTags trims, lowercases, de-duplicates and sorts tags.
func NormalizeTags(tags []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Store) loadTags(ctx context.Context, items []*model.Item) error {
	if len(items) == 0 {
		return nil
	}
	byID := make(map[int64]*model.Item, len(items))
	args := make([]any, 0, len(items))
	ph := make([]string, 0, len(items))
	for _, it := range items {
		byID[it.ID] = it
		args = append(args, it.ID)
		ph = append(ph, "?")
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT item_id, tag FROM item_tags WHERE item_id IN (`+strings.Join(ph, ",")+`) ORDER BY tag`, args...) //nolint:gosec // only "?" placeholders are joined
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id int64
		var tag string
		if err := rows.Scan(&id, &tag); err != nil {
			return err
		}
		byID[id].Tags = append(byID[id].Tags, tag)
	}
	return rows.Err()
}

// CreateItem inserts an item and its tags, setting it.ID.
func (s *Store) CreateItem(ctx context.Context, it *model.Item) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.now().Unix()
	if it.Source == "" {
		it.Source = model.SourceUI
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO items (name, type, owner, expiry_date, source, notes, renewal_link, thresholds, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		it.Name, it.Type, it.Owner, it.ExpiryDate.Format(model.DateLayout), it.Source, it.Notes,
		it.RenewalLink, model.FormatThresholds(it.Thresholds), now, now)
	if err != nil {
		return err
	}
	it.ID, _ = res.LastInsertId()
	if err := replaceTags(ctx, tx, it.ID, it.Tags); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateItem rewrites an item's editable fields and tags.
func (s *Store) UpdateItem(ctx context.Context, it *model.Item) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx,
		`UPDATE items SET name = ?, type = ?, owner = ?, expiry_date = ?, notes = ?, renewal_link = ?,
		        thresholds = ?, updated_at = ? WHERE id = ?`,
		it.Name, it.Type, it.Owner, it.ExpiryDate.Format(model.DateLayout), it.Notes, it.RenewalLink,
		model.FormatThresholds(it.Thresholds), s.now().Unix(), it.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := replaceTags(ctx, tx, it.ID, it.Tags); err != nil {
		return err
	}
	return tx.Commit()
}

type execer interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

func replaceTags(ctx context.Context, tx execer, id int64, tags []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM item_tags WHERE item_id = ?`, id); err != nil {
		return err
	}
	for _, t := range NormalizeTags(tags) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO item_tags (item_id, tag) VALUES (?, ?)`, id, t); err != nil {
			return err
		}
	}
	return nil
}

// DeleteItem removes an item; tags and alerts cascade.
func (s *Store) DeleteItem(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM items WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetItem loads one item with its tags.
func (s *Store) GetItem(ctx context.Context, id int64) (*model.Item, error) {
	it, err := scanItem(s.db.QueryRowContext(ctx, `SELECT `+itemCols+` FROM items WHERE id = ?`, id))
	if err != nil {
		return nil, err
	}
	if err := s.loadTags(ctx, []*model.Item{it}); err != nil {
		return nil, err
	}
	return it, nil
}

// ListFilter selects and orders items.
type ListFilter struct {
	Q        string
	Type     string
	Tag      string
	Owner    string
	Status   engine.Status
	Sort     string // expiry, -expiry, name, -name
	Page     int    // 1-based
	PageSize int
	Today    time.Time
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func (f ListFilter) where() (string, []any) {
	var conds []string
	var args []any
	if q := strings.TrimSpace(f.Q); q != "" {
		like := "%" + escapeLike(strings.ToLower(q)) + "%"
		conds = append(conds, `(LOWER(name) LIKE ? ESCAPE '\' OR LOWER(owner) LIKE ? ESCAPE '\' OR LOWER(notes) LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like)
	}
	if f.Type != "" {
		conds = append(conds, `type = ?`)
		args = append(args, f.Type)
	}
	if f.Owner != "" {
		conds = append(conds, `owner = ?`)
		args = append(args, f.Owner)
	}
	if f.Tag != "" {
		conds = append(conds, `id IN (SELECT item_id FROM item_tags WHERE tag = ?)`)
		args = append(args, strings.ToLower(f.Tag))
	}
	if f.Status != "" {
		from, to := engine.StatusBounds(f.Status, f.Today)
		if from != "" {
			conds = append(conds, `expiry_date >= ?`)
			args = append(args, from)
		}
		if to != "" {
			conds = append(conds, `expiry_date <= ?`)
			args = append(args, to)
		}
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func orderBy(sortKey string) string {
	switch sortKey {
	case "-expiry":
		return " ORDER BY expiry_date DESC, id DESC"
	case "name":
		return " ORDER BY LOWER(name) ASC, id ASC"
	case "-name":
		return " ORDER BY LOWER(name) DESC, id DESC"
	default:
		return " ORDER BY expiry_date ASC, id ASC"
	}
}

// ListItems returns one page of items and the total number of matches.
func (s *Store) ListItems(ctx context.Context, f ListFilter) ([]*model.Item, int, error) {
	where, args := f.where()
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM items`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.PageSize < 1 {
		f.PageSize = 25
	}
	if f.Page < 1 {
		f.Page = 1
	}
	q := `SELECT ` + itemCols + ` FROM items` + where + orderBy(f.Sort) + ` LIMIT ? OFFSET ?` //nolint:gosec // fragments are constants or whitelisted; values are bound parameters
	rows, err := s.db.QueryContext(ctx, q, append(args, f.PageSize, (f.Page-1)*f.PageSize)...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []*model.Item
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, s.loadTags(ctx, out)
}

// AllItems returns every item (used by the scheduler).
func (s *Store) AllItems(ctx context.Context) ([]*model.Item, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+itemCols+` FROM items ORDER BY expiry_date ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*model.Item
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// StatusCounts returns the number of items per status for the given day.
func (s *Store) StatusCounts(ctx context.Context, today time.Time) (map[engine.Status]int, error) {
	out := map[engine.Status]int{}
	for _, st := range engine.Statuses {
		var n int
		f := ListFilter{Status: st, Today: today}
		where, args := f.where()
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM items`+where, args...).Scan(&n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, nil
}

// Facets returns distinct owners and tags for filter dropdowns.
func (s *Store) Facets(ctx context.Context) (owners, tags []string, err error) {
	owners, err = s.distinct(ctx, `SELECT DISTINCT owner FROM items WHERE owner <> '' ORDER BY owner`)
	if err != nil {
		return nil, nil, err
	}
	tags, err = s.distinct(ctx, `SELECT DISTINCT tag FROM item_tags ORDER BY tag`)
	return owners, tags, err
}

func (s *Store) distinct(ctx context.Context, q string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
