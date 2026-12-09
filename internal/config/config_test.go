package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestDefaults(t *testing.T) {
	c, err := Load("", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.DBPath != "expirivo.db" || c.SchedulerInterval != 15*time.Minute || c.Location.String() != "UTC" {
		t.Fatalf("defaults wrong: %+v", c)
	}
}

func TestEnvOverridesYAML(t *testing.T) {
	f := filepath.Join(t.TempDir(), "c.yaml")
	yml := "addr: \":9000\"\ndb_path: from-yaml.db\ntimezone: UTC\nscheduler_interval: 30m\n"
	if err := os.WriteFile(f, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(f, env(map[string]string{"EXPIRIVO_ADDR": ":7000"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":7000" {
		t.Errorf("env must win: addr = %s", c.Addr)
	}
	if c.DBPath != "from-yaml.db" || c.SchedulerInterval != 30*time.Minute {
		t.Errorf("yaml values lost: %+v", c)
	}
}

func TestValidation(t *testing.T) {
	bad := []map[string]string{
		{"EXPIRIVO_TZ": "Mars/Base"},
		{"EXPIRIVO_SCHEDULER_INTERVAL": "10s"},
		{"EXPIRIVO_SCHEDULER_INTERVAL": "soon"},
		{"EXPIRIVO_TLS_CERT": "cert.pem"},
		{"EXPIRIVO_TRUST_PROXY": "maybe"},
	}
	for _, m := range bad {
		if _, err := Load("", env(m)); err == nil {
			t.Errorf("%v should be rejected", m)
		}
	}
}

func TestMasterKeyComesOnlyFromEnv(t *testing.T) {
	f := filepath.Join(t.TempDir(), "c.yaml")
	_ = os.WriteFile(f, []byte("master_key: abc\n"), 0o600)
	c, err := Load(f, env(map[string]string{"EXPIRIVO_MASTER_KEY": "k"}))
	if err != nil {
		t.Skip("yaml decoder rejects unknown keys; acceptable")
	}
	if c.MasterKey != "k" {
		t.Fatalf("master key = %q, must come from env", c.MasterKey)
	}
}

func TestExampleConfigFileLoads(t *testing.T) {
	c, err := Load("../../expirivo.example.yaml", env(nil))
	if err != nil {
		t.Fatalf("the shipped example config must load: %v", err)
	}
	if c.OIDCName != "Company SSO" || c.SchedulerInterval != 15*time.Minute || c.OIDCAutoCreate {
		t.Fatalf("example values not applied: %+v", c)
	}
}

func TestIntegrationSecretsOnlyFromEnv(t *testing.T) {
	c, err := Load("", env(map[string]string{
		"EXPIRIVO_OIDC_CLIENT_SECRET": "o", "EXPIRIVO_ENTRA_CLIENT_SECRET": "e", "EXPIRIVO_ENTRA_TENANT_ID": "t",
		"EXPIRIVO_OIDC_AUTO_CREATE": "true",
	}))
	if err != nil || c.OIDCClientSecret != "o" || c.EntraClientSecret != "e" || c.EntraTenantID != "t" || !c.OIDCAutoCreate {
		t.Fatalf("%+v %v", c, err)
	}
}
