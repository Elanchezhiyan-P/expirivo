package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
)

// GetUserByIdentity returns the user linked to an OIDC issuer and subject.
func (s *Store) GetUserByIdentity(ctx context.Context, issuer, subject string) (*model.User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT u.id, u.username, u.email, u.password_hash, u.role, u.disabled, u.created_at
		   FROM identities i JOIN users u ON u.id = i.user_id
		  WHERE i.issuer = ? AND i.subject = ?`, issuer, subject))
}

// GetUserByUniqueEmail returns the only user with this email (case
// insensitive). It returns ErrNotFound when there is none or more than one, so
// that an ambiguous match is never linked automatically.
func (s *Store) GetUserByUniqueEmail(ctx context.Context, email string) (*model.User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users WHERE email <> '' AND LOWER(email) = LOWER(?)`, email)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var found *model.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		if found != nil {
			return nil, ErrNotFound
		}
		found = u
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if found == nil {
		return nil, ErrNotFound
	}
	return found, nil
}

// LinkIdentity connects an OIDC identity to a user.
func (s *Store) LinkIdentity(ctx context.Context, issuer, subject string, userID int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO identities (issuer, subject, user_id, created_at) VALUES (?, ?, ?, ?)`,
		issuer, subject, userID, s.now().Unix())
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// CreateOIDCUser creates a password-less user and links the identity in one
// transaction. The username is made unique by appending a number if needed.
func (s *Store) CreateOIDCUser(ctx context.Context, baseUsername, email, role, issuer, subject string) (*model.User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	username := baseUsername
	var id int64
	for i := 2; ; i++ {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE LOWER(username) = LOWER(?)`, username).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			break
		}
		if i > 50 {
			return nil, errors.New("could not find a free username")
		}
		username = fmt.Sprintf("%s-%d", baseUsername, i)
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO users (username, email, password_hash, role, disabled, created_at) VALUES (?, ?, '', ?, 0, ?)`,
		username, email, role, s.now().Unix())
	if err != nil {
		return nil, err
	}
	id, _ = res.LastInsertId()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO identities (issuer, subject, user_id, created_at) VALUES (?, ?, ?, ?)`,
		issuer, subject, id, s.now().Unix()); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetUser(ctx, id)
}

// ---- API tokens ----

// APIToken is a stored integration token (the secret is never stored).
type APIToken struct {
	ID         int64
	Name       string
	Scope      string
	CreatedBy  int64
	TokenHash  string
	CreatedAt  time.Time
	LastUsedAt time.Time
}

// API token scopes.
const (
	ScopeRead  = "read"
	ScopeWrite = "write"
)

// CreateAPIToken stores a token by its hash.
func (s *Store) CreateAPIToken(ctx context.Context, name, hash, scope string, createdBy int64) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO api_tokens (name, token_hash, scope, created_by, created_at) VALUES (?, ?, ?, ?, ?)`,
		name, hash, scope, createdBy, s.now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetAPITokenByHash looks a token up by the SHA-256 hash of its secret.
func (s *Store) GetAPITokenByHash(ctx context.Context, hash string) (*APIToken, error) {
	var t APIToken
	var created, used int64
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, scope, created_by, token_hash, created_at, last_used_at FROM api_tokens WHERE token_hash = ?`, hash).
		Scan(&t.ID, &t.Name, &t.Scope, &t.CreatedBy, &t.TokenHash, &created, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.CreatedAt = time.Unix(created, 0).UTC()
	if used > 0 {
		t.LastUsedAt = time.Unix(used, 0).UTC()
	}
	return &t, nil
}

// TouchAPIToken records use, at most once a minute per token.
func (s *Store) TouchAPIToken(ctx context.Context, id int64) error {
	now := s.now().Unix()
	_, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ? AND last_used_at < ?`, now, id, now-60)
	return err
}

// ListAPITokens returns all tokens, newest first.
func (s *Store) ListAPITokens(ctx context.Context) ([]*APIToken, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, scope, created_by, created_at, last_used_at FROM api_tokens ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*APIToken
	for rows.Next() {
		var t APIToken
		var created, used int64
		if err := rows.Scan(&t.ID, &t.Name, &t.Scope, &t.CreatedBy, &created, &used); err != nil {
			return nil, err
		}
		t.CreatedAt = time.Unix(created, 0).UTC()
		if used > 0 {
			t.LastUsedAt = time.Unix(used, 0).UTC()
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// DeleteAPIToken revokes a token.
func (s *Store) DeleteAPIToken(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpsertExternal creates or updates the single item of source identified by
// d.ExternalID. It reports whether the item was created.
func (s *Store) UpsertExternal(ctx context.Context, source string, d model.Discovered) (id int64, created bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.now().Unix()
	exp := d.ExpiryDate.Format(model.DateLayout)
	thr := model.FormatThresholds(d.Thresholds)
	err = tx.QueryRowContext(ctx, `SELECT id FROM items WHERE source = ? AND external_id = ?`, source, d.ExternalID).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		r, err := tx.ExecContext(ctx,
			`INSERT INTO items (name, type, owner, expiry_date, source, external_id, notes, renewal_link, thresholds, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.Name, d.Type, d.Owner, exp, source, d.ExternalID, d.Notes, d.RenewalLink, thr, now, now)
		if err != nil {
			return 0, false, err
		}
		id, _ = r.LastInsertId()
		created = true
	case err != nil:
		return 0, false, err
	default:
		if _, err := tx.ExecContext(ctx,
			`UPDATE items SET name = ?, type = ?, owner = ?, expiry_date = ?, notes = ?, renewal_link = ?,
			        thresholds = ?, updated_at = ? WHERE id = ?`,
			d.Name, d.Type, d.Owner, exp, d.Notes, d.RenewalLink, thr, now, id); err != nil {
			return 0, false, err
		}
	}
	if err := replaceTags(ctx, tx, id, d.Tags); err != nil {
		return 0, false, err
	}
	return id, created, tx.Commit()
}

// GetItemByExternalID loads an item by source and external id.
func (s *Store) GetItemByExternalID(ctx context.Context, source, externalID string) (*model.Item, error) {
	it, err := scanItem(s.db.QueryRowContext(ctx,
		`SELECT `+itemCols+` FROM items WHERE source = ? AND external_id = ?`, source, externalID))
	if err != nil {
		return nil, err
	}
	if err := s.loadTags(ctx, []*model.Item{it}); err != nil {
		return nil, err
	}
	return it, nil
}

// NormalizeEmail lower-cases and trims an email for comparison.
func NormalizeEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }
