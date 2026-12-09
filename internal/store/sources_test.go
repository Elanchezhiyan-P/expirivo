package store

import (
	"context"
	"errors"
	"testing"

	"github.com/Elanchezhiyan-P/expirivo/internal/model"
)

func disc(id, name, exp string) model.Discovered {
	return model.Discovered{ExternalID: id, Name: name, Type: model.TypeCertificate, ExpiryDate: day(exp), Tags: []string{"T"}}
}

func TestSyncSourceAddUpdateRemoveKeep(t *testing.T) {
	s, ctx := open(t), context.Background()
	res, err := s.SyncSource(ctx, model.SourceInventory, []model.Discovered{
		disc("a", "A", "2027-01-01"), disc("b", "B", "2027-02-01"), disc("c", "C", "2027-03-01"),
	}, nil)
	if err != nil || res.Added != 3 {
		t.Fatalf("first sync = %+v, %v", res, err)
	}
	all, _ := s.AllItems(ctx)
	var idA int64
	for _, it := range all {
		if it.ExternalID == "a" {
			idA = it.ID
		}
	}
	// a updated, b removed, c kept (its lookup failed), d added
	res, err = s.SyncSource(ctx, model.SourceInventory, []model.Discovered{
		disc("a", "A renamed", "2028-01-01"), disc("d", "D", "2027-04-01"),
	}, []string{"c"})
	if err != nil || res.Added != 1 || res.Updated != 1 || res.Removed != 1 {
		t.Fatalf("second sync = %+v, %v", res, err)
	}
	a, err := s.GetItem(ctx, idA)
	if err != nil || a.Name != "A renamed" || a.ExpiryDate.Year() != 2028 || a.Source != model.SourceInventory {
		t.Fatalf("id not preserved or not updated: %+v %v", a, err)
	}
	if len(a.Tags) != 1 || a.Tags[0] != "t" {
		t.Fatalf("tags = %v", a.Tags)
	}
	all, _ = s.AllItems(ctx)
	if len(all) != 3 {
		t.Fatalf("items after sync = %d, want 3 (a, c, d)", len(all))
	}
}

func TestSyncSourceIsolatedPerSourceAndFromUIItems(t *testing.T) {
	s, ctx := open(t), context.Background()
	ui := &model.Item{Name: "ui", Type: model.TypeOther, ExpiryDate: day("2027-01-01")}
	_ = s.CreateItem(ctx, ui)
	_, _ = s.SyncSource(ctx, model.SourceInventory, []model.Discovered{disc("x", "X", "2027-01-01")}, nil)
	_, _ = s.SyncSource(ctx, model.SourceTLSProbe, []model.Discovered{disc("x", "X probe", "2027-01-01")}, nil)
	// an empty inventory removes only inventory items
	if _, err := s.SyncSource(ctx, model.SourceInventory, nil, nil); err != nil {
		t.Fatal(err)
	}
	all, _ := s.AllItems(ctx)
	if len(all) != 2 {
		t.Fatalf("items = %d, want ui + tls-probe", len(all))
	}
}

func TestTargets(t *testing.T) {
	s, ctx := open(t), context.Background()
	tg := &model.Target{Kind: model.TargetTLS, Value: "example.com:443", Owner: "bob", Tags: []string{"B", "a"}}
	if err := s.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateTarget(ctx, &model.Target{Kind: model.TargetTLS, Value: "example.com:443"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate err = %v", err)
	}
	if err := s.RecordTargetResult(ctx, tg.ID, "boom"); err != nil {
		t.Fatal(err)
	}
	list, _ := s.ListTargets(ctx, model.TargetTLS)
	if len(list) != 1 || list[0].LastError != "boom" || list[0].LastChecked.IsZero() || len(list[0].Tags) != 2 {
		t.Fatalf("list = %+v", list)
	}
	if other, _ := s.ListTargets(ctx, model.TargetRDAP); len(other) != 0 {
		t.Fatal("kinds must be separate")
	}
	if err := s.DeleteTarget(ctx, tg.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTarget(ctx, tg.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete err = %v", err)
	}
}
