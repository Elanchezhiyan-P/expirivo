// Package config loads settings from an optional YAML file and environment
// variables. Environment variables win.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

// Config holds runtime settings.
type Config struct {
	Addr                string        `yaml:"addr"`
	DBPath              string        `yaml:"db_path"`
	TLSCert             string        `yaml:"tls_cert"`
	TLSKey              string        `yaml:"tls_key"`
	Timezone            string        `yaml:"timezone"`
	SchedulerInterval   time.Duration `yaml:"scheduler_interval"`
	LogLevel            string        `yaml:"log_level"`
	LogFormat           string        `yaml:"log_format"`
	TrustProxy          bool          `yaml:"trust_proxy"`
	AllowPrivateTargets bool          `yaml:"allow_private_targets"`
	BaseURL             string        `yaml:"base_url"`
	InventoryFile       string        `yaml:"inventory_file"`
	OIDCIssuer          string        `yaml:"oidc_issuer"`
	OIDCClientID        string        `yaml:"oidc_client_id"`
	OIDCName            string        `yaml:"oidc_name"`
	OIDCAutoCreate      bool          `yaml:"oidc_auto_create"`
	EntraTenantID       string        `yaml:"entra_tenant_id"`
	EntraClientID       string        `yaml:"entra_client_id"`

	// Master key sources. The key itself is never read from the YAML file.
	MasterKey     string `yaml:"-"`
	MasterKeyFile string `yaml:"-"`
	MasterKeyOld  string `yaml:"-"`

	// Secrets for external integrations come only from the environment.
	OIDCClientSecret  string `yaml:"-"`
	EntraClientSecret string `yaml:"-"`

	Location *time.Location `yaml:"-"`
}

// Defaults returns the built-in configuration.
func Defaults() Config {
	return Config{
		Addr:              ":8080",
		DBPath:            "expirivo.db",
		Timezone:          "UTC",
		SchedulerInterval: 15 * time.Minute,
		LogLevel:          "info",
		LogFormat:         "text",
	}
}

// Load applies defaults, then the YAML file at path (when non-empty or when
// EXPIRIVO_CONFIG is set), then environment variables.
func Load(path string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	c := Defaults()
	if path == "" {
		path = getenv("EXPIRIVO_CONFIG")
	}
	if path != "" {
		data, err := os.ReadFile(path) //nolint:gosec // operator supplied config path
		if err != nil {
			return c, fmt.Errorf("read config file: %w", err)
		}
		if err := yaml.Unmarshal(data, &c); err != nil {
			return c, fmt.Errorf("parse config file: %w", err)
		}
	}
	if err := applyEnv(&c, getenv); err != nil {
		return c, err
	}
	return c, c.finish()
}

func applyEnv(c *Config, getenv func(string) string) error {
	str := func(key string, dst *string) {
		if v := getenv(key); v != "" {
			*dst = v
		}
	}
	str("EXPIRIVO_ADDR", &c.Addr)
	str("EXPIRIVO_DB", &c.DBPath)
	str("EXPIRIVO_TLS_CERT", &c.TLSCert)
	str("EXPIRIVO_TLS_KEY", &c.TLSKey)
	str("EXPIRIVO_TZ", &c.Timezone)
	str("EXPIRIVO_LOG_LEVEL", &c.LogLevel)
	str("EXPIRIVO_LOG_FORMAT", &c.LogFormat)
	str("EXPIRIVO_BASE_URL", &c.BaseURL)
	str("EXPIRIVO_INVENTORY", &c.InventoryFile)
	str("EXPIRIVO_OIDC_ISSUER", &c.OIDCIssuer)
	str("EXPIRIVO_OIDC_CLIENT_ID", &c.OIDCClientID)
	str("EXPIRIVO_OIDC_NAME", &c.OIDCName)
	str("EXPIRIVO_ENTRA_TENANT_ID", &c.EntraTenantID)
	str("EXPIRIVO_ENTRA_CLIENT_ID", &c.EntraClientID)
	c.EntraClientSecret = getenv("EXPIRIVO_ENTRA_CLIENT_SECRET")
	c.OIDCClientSecret = getenv("EXPIRIVO_OIDC_CLIENT_SECRET")
	c.MasterKey = getenv("EXPIRIVO_MASTER_KEY")
	c.MasterKeyFile = getenv("EXPIRIVO_MASTER_KEY_FILE")
	c.MasterKeyOld = getenv("EXPIRIVO_MASTER_KEY_OLD")
	if v := getenv("EXPIRIVO_SCHEDULER_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("EXPIRIVO_SCHEDULER_INTERVAL: %w", err)
		}
		c.SchedulerInterval = d
	}
	for key, dst := range map[string]*bool{
		"EXPIRIVO_TRUST_PROXY":           &c.TrustProxy,
		"EXPIRIVO_ALLOW_PRIVATE_TARGETS": &c.AllowPrivateTargets,
		"EXPIRIVO_OIDC_AUTO_CREATE":      &c.OIDCAutoCreate,
	} {
		if v := getenv(key); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("%s: expected true or false", key)
			}
			*dst = b
		}
	}
	return nil
}

func (c *Config) finish() error {
	loc, err := time.LoadLocation(c.Timezone)
	if err != nil {
		return fmt.Errorf("timezone %q: %w", c.Timezone, err)
	}
	c.Location = loc
	if c.SchedulerInterval < time.Minute {
		return errors.New("scheduler interval must be at least 1m")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("EXPIRIVO_TLS_CERT and EXPIRIVO_TLS_KEY must be set together")
	}
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	return nil
}

// SlogLevel maps the configured level name to a slog level.
func (c Config) SlogLevel() slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(c.LogLevel)); err != nil {
		return slog.LevelInfo
	}
	return l
}
