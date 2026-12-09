package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
	"github.com/Elanchezhiyan-P/expirivo/internal/secrets"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
	"github.com/Elanchezhiyan-P/expirivo/internal/testutil"
)

func setupCheck(t *testing.T) (db, key string) {
	t.Helper()
	dir := testutil.TempDir(t)
	db = filepath.Join(dir, "c.db")
	key, _ = secrets.GenerateKey()
	t.Setenv("EXPIRIVO_DB", db)
	t.Setenv("EXPIRIVO_MASTER_KEY", key)
	t.Setenv("EXPIRIVO_MASTER_KEY_FILE", "")
	t.Setenv("EXPIRIVO_CONFIG", "")
	t.Setenv("EXPIRIVO_INVENTORY", "")
	return db, key
}

func seedItem(t *testing.T, db string, expiry time.Time) {
	t.Helper()
	st, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.CreateItem(context.Background(), &model.Item{Name: "i", Type: model.TypeAPIKey, ExpiryDate: expiry}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckExitCodes(t *testing.T) {
	today := time.Now().UTC().Truncate(24 * time.Hour)

	t.Run("healthy is 0", func(t *testing.T) {
		db, _ := setupCheck(t)
		seedItem(t, db, today.AddDate(1, 0, 0))
		var out bytes.Buffer
		code, err := runCheck(context.Background(), nil, &out)
		if err != nil || code != 0 || !strings.Contains(out.String(), "items=1") {
			t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
		}
	})
	t.Run("expired is 1", func(t *testing.T) {
		db, _ := setupCheck(t)
		seedItem(t, db, today.AddDate(0, 0, -10))
		var out bytes.Buffer
		code, err := runCheck(context.Background(), nil, &out)
		if err != nil || code != 1 || !strings.Contains(out.String(), "expired=1") {
			t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
		}
		if !strings.Contains(out.String(), "no enabled notification channel") {
			t.Fatalf("missing channel warning: %q", out.String())
		}
	})
	t.Run("missing key is 2", func(t *testing.T) {
		setupCheck(t)
		t.Setenv("EXPIRIVO_MASTER_KEY", "")
		code, err := runCheck(context.Background(), nil, &bytes.Buffer{})
		if err == nil || code != 2 {
			t.Fatalf("code=%d err=%v", code, err)
		}
	})
	t.Run("bad inventory is 2", func(t *testing.T) {
		setupCheck(t)
		bad := filepath.Join(testutil.TempDir(t), "inv.yaml")
		_ = os.WriteFile(bad, []byte("items:\n  - id: a\n"), 0o600)
		t.Setenv("EXPIRIVO_INVENTORY", bad)
		var out bytes.Buffer
		code, err := runCheck(context.Background(), nil, &out)
		if err != nil || code != 2 || !strings.Contains(out.String(), "source_errors=1") {
			t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
		}
	})
	t.Run("inventory items are loaded and evaluated", func(t *testing.T) {
		setupCheck(t)
		inv := filepath.Join(testutil.TempDir(t), "inv.yaml")
		exp := today.AddDate(0, 0, 3).Format(model.DateLayout)
		_ = os.WriteFile(inv, []byte("items:\n  - id: a\n    name: A\n    type: license\n    expires: "+exp+"\n"), 0o600)
		t.Setenv("EXPIRIVO_INVENTORY", inv)
		var out bytes.Buffer
		code, err := runCheck(context.Background(), nil, &out)
		if err != nil || code != 1 || !strings.Contains(out.String(), "due_within_7_days=1") {
			t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
		}
	})
}
