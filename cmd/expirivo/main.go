// Command expirivo is a self-hosted expiry tracker.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Elanchezhiyan-P/expirivo/internal/auth"
	"github.com/Elanchezhiyan-P/expirivo/internal/config"
	"github.com/Elanchezhiyan-P/expirivo/internal/engine"
	"github.com/Elanchezhiyan-P/expirivo/internal/notify"
	"github.com/Elanchezhiyan-P/expirivo/internal/oidc"
	"github.com/Elanchezhiyan-P/expirivo/internal/scheduler"
	"github.com/Elanchezhiyan-P/expirivo/internal/secrets"
	"github.com/Elanchezhiyan-P/expirivo/internal/store"
	"github.com/Elanchezhiyan-P/expirivo/internal/web"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `Usage: expirivo <command> [flags]

Commands:
  serve        Run the web UI and the in-process scheduler
  check        Refresh sources, evaluate all items once, send due alerts, exit
               (0 ok, 1 an item is expired or due within 7 days, 2 error)
  genkey       Print a new random master key (base64)
  rotate-key   Re-encrypt stored secrets: EXPIRIVO_MASTER_KEY_OLD -> EXPIRIVO_MASTER_KEY
  healthcheck  Probe /healthz on the local server (for container health checks)
  version      Print the version

Configuration is read from environment variables and an optional YAML file
(--config or EXPIRIVO_CONFIG). Environment variables win. See README.md.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(ctx, os.Args[2:])
	case "check":
		var code int
		if code, err = runCheck(ctx, os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
		}
		stop()
		os.Exit(code)
	case "genkey":
		var k string
		if k, err = secrets.GenerateKey(); err == nil {
			fmt.Println(k)
		}
	case "rotate-key":
		err = runRotate(ctx, os.Args[2:])
	case "healthcheck":
		err = runHealthcheck(ctx, os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("expirivo", version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func loadConfig(name string, args []string) (config.Config, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", "", "path to YAML config file")
	if err := fs.Parse(args); err != nil {
		return config.Config{}, err
	}
	return config.Load(*path, nil)
}

func newLogger(c config.Config) *slog.Logger {
	opts := &slog.HandlerOptions{Level: c.SlogLevel()}
	if c.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func runServe(ctx context.Context, args []string) error {
	cfg, err := loadConfig("serve", args)
	if err != nil {
		return err
	}
	log := newLogger(cfg)

	// Refuse to start without the master key.
	key, err := secrets.LoadKey(cfg.MasterKey, cfg.MasterKeyFile)
	if err != nil {
		return err
	}
	box, err := secrets.NewBox(key)
	if err != nil {
		return err
	}

	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	var oidcProv *oidc.Provider
	if cfg.OIDCIssuer != "" {
		oc := oidc.Config{
			Issuer: cfg.OIDCIssuer, ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret,
			RedirectURL: cfg.BaseURL + "/auth/oidc/callback", Name: cfg.OIDCName,
		}
		if err := oc.Validate(); err != nil {
			return err
		}
		oidcProv = oidc.New(oc)
	}

	sources, err := buildSources(cfg, st)
	if err != nil {
		return err
	}
	notifyOpts := notify.Options{AllowPrivateTargets: cfg.AllowPrivateTargets}
	sched := &scheduler.Scheduler{
		Store: st, Box: box, Clock: engine.SystemClock(), Location: cfg.Location,
		Notify: notifyOpts, BaseURL: cfg.BaseURL, Log: log, Interval: cfg.SchedulerInterval,
		Sources: sources,
	}

	srv, err := web.New(web.Options{
		Store: st, Box: box, Hasher: auth.NewHasher(auth.DefaultParams, 2), Clock: engine.SystemClock(),
		Location: cfg.Location, Log: log, Notify: notifyOpts, TrustProxy: cfg.TrustProxy, Version: version,
		RefreshSource: sched.RefreshByName, OIDC: oidcProv, OIDCAutoCreate: cfg.OIDCAutoCreate,
	})
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr: cfg.Addr, Handler: srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	if cfg.TLSCert != "" {
		// TLS 1.3 only. CurvePreferences is deliberately left unset so Go's
		// default hybrid post-quantum key exchange stays enabled.
		httpSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}

	schedCtx, cancelSched := context.WithCancel(ctx)
	defer cancelSched()
	schedDone := make(chan struct{})
	go func() { defer close(schedDone); sched.Run(schedCtx) }()

	errCh := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", cfg.Addr, "tls", cfg.TLSCert != "", "version", version)
		if cfg.TLSCert != "" {
			errCh <- httpSrv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errCh <- httpSrv.ListenAndServe()
		}
	}()

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cancelSched()
	err = httpSrv.Shutdown(shutCtx)
	<-schedDone
	return err
}

func runRotate(ctx context.Context, args []string) error {
	cfg, err := loadConfig("rotate-key", args)
	if err != nil {
		return err
	}
	if cfg.MasterKeyOld == "" {
		return errors.New("set EXPIRIVO_MASTER_KEY_OLD to the previous key")
	}
	oldKey, err := secrets.DecodeKey(cfg.MasterKeyOld)
	if err != nil {
		return fmt.Errorf("old key: %w", err)
	}
	newKey, err := secrets.LoadKey(cfg.MasterKey, cfg.MasterKeyFile)
	if err != nil {
		return fmt.Errorf("new key: %w", err)
	}
	oldBox, err := secrets.NewBox(oldKey)
	if err != nil {
		return err
	}
	newBox, err := secrets.NewBox(newKey)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	chans, err := st.ListChannels(ctx, false)
	if err != nil {
		return err
	}
	// Decrypt everything first so a wrong old key changes nothing.
	plain := make([]string, len(chans))
	for i, c := range chans {
		if c.SecretEnc == "" {
			continue
		}
		if plain[i], err = oldBox.Open(c.SecretEnc); err != nil {
			return fmt.Errorf("channel %q: %w", c.Name, err)
		}
	}
	for i, c := range chans {
		if c.SecretEnc == "" {
			continue
		}
		if c.SecretEnc, err = newBox.Seal(plain[i]); err != nil {
			return err
		}
		if err := st.UpdateChannel(ctx, c); err != nil {
			return err
		}
	}
	fmt.Printf("re-encrypted %d channel(s). Remove EXPIRIVO_MASTER_KEY_OLD and start serve with the new key.\n", len(chans))
	return nil
}

func runHealthcheck(ctx context.Context, args []string) error {
	cfg, err := loadConfig("healthcheck", args)
	if err != nil {
		return err
	}
	addr := cfg.Addr
	if len(addr) > 0 && addr[0] == ':' {
		addr = "127.0.0.1" + addr
	}
	scheme := "http"
	client := &http.Client{Timeout: 3 * time.Second}
	if cfg.TLSCert != "" {
		scheme = "https"
		// Loopback probe of our own listener; the certificate name may differ.
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}} //nolint:gosec
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+addr+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %d", resp.StatusCode)
	}
	return nil
}
