package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const valid = `
items:
  - id: payments-cert
    name: Payments API certificate
    type: certificate
    owner: alice
    tags: [prod, Payments]
    expires: 2027-03-01
    renewal_link: https://example.com/renew
    thresholds: [60, 30]
  - id: vendor-support
    name: Vendor support contract
    type: contract
    expires: "2027-06-30"
`

func TestParseValid(t *testing.T) {
	items, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %d", len(items))
	}
	a := items[0]
	if a.ExternalID != "payments-cert" || a.Type != "certificate" || a.Owner != "alice" ||
		!a.ExpiryDate.Equal(time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("first item wrong: %+v", a)
	}
	if len(a.Thresholds) != 2 || a.Thresholds[0] != 60 {
		t.Fatalf("thresholds = %v", a.Thresholds)
	}
	if !items[1].ExpiryDate.Equal(time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("quoted date wrong: %v", items[1].ExpiryDate)
	}
}

func TestParseReportsAllProblems(t *testing.T) {
	_, err := Parse([]byte(`
items:
  - id: a
    name: ok
    type: api_key
    expires: 2027-01-01
  - id: a
    name: duplicate
    type: api_key
    expires: 2027-01-01
  - id: "bad id!"
    name: ""
    type: nonsense
    expires: 01/02/2027
    renewal_link: javascript:alert(1)
    thresholds: [0]
`))
	if err == nil {
		t.Fatal("expected errors")
	}
	msg := err.Error()
	for _, want := range []string{"duplicate id", "id is required", "name is required", "type must be", "expires must be", "renewal_link", "thresholds"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in:\n%s", want, msg)
		}
	}
}

func TestParseRejectsBrokenYAMLAndMissingFile(t *testing.T) {
	if _, err := Parse([]byte("items: [unterminated")); err == nil {
		t.Fatal("broken yaml accepted")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestLoadFromFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "inv.yaml")
	if err := os.WriteFile(p, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Source{Path: p}.Discover(t.Context())
	if err != nil || len(res.Items) != 2 {
		t.Fatalf("Discover = %d items, %v", len(res.Items), err)
	}
}
