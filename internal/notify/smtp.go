package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// SMTP security modes.
const (
	SMTPStartTLS = "starttls"
	SMTPTLS      = "tls"
	SMTPNone     = "none"
)

type smtpNotifier struct {
	host, port, username, password, security string
	from                                     *mail.Address
	to                                       []*mail.Address
}

// ParseAddresses parses a comma separated recipient list.
func ParseAddresses(s string) ([]*mail.Address, error) {
	var out []*mail.Address
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		a, err := mail.ParseAddress(p)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q", p)
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, errors.New("at least one recipient is required")
	}
	return out, nil
}

func newSMTP(cfg map[string]string, password string) (Notifier, error) {
	n := &smtpNotifier{
		host: cfg["host"], port: cfg["port"], username: cfg["username"],
		password: password, security: cfg["security"],
	}
	if n.host == "" {
		return nil, errors.New("smtp: host is required")
	}
	if p, err := strconv.Atoi(n.port); err != nil || p < 1 || p > 65535 {
		return nil, errors.New("smtp: port must be 1-65535")
	}
	switch n.security {
	case SMTPStartTLS, SMTPTLS, SMTPNone:
	case "":
		n.security = SMTPStartTLS
	default:
		return nil, errors.New("smtp: security must be starttls, tls or none")
	}
	from, err := mail.ParseAddress(cfg["from"])
	if err != nil {
		return nil, errors.New("smtp: invalid from address")
	}
	n.from = from
	if n.to, err = ParseAddresses(cfg["to"]); err != nil {
		return nil, fmt.Errorf("smtp: %w", err)
	}
	return n, nil
}

func (n *smtpNotifier) Kind() string { return "smtp" }

// sanitizeHeader strips CR and LF to prevent header injection.
func sanitizeHeader(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func (n *smtpNotifier) Send(ctx context.Context, m Message) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	addr := net.JoinHostPort(n.host, n.port)
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	tlsCfg := &tls.Config{ServerName: n.host, MinVersion: tls.VersionTLS12}
	if n.security == SMTPTLS {
		conn = tls.Client(conn, tlsCfg)
	}
	c, err := smtp.NewClient(conn, n.host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp handshake: %w", err)
	}
	defer func() { _ = c.Close() }()
	if n.security == SMTPStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("server does not offer STARTTLS; choose security 'none' only on trusted networks")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("starttls: %w", err)
		}
	}
	if n.username != "" {
		if n.security == SMTPNone {
			return errors.New("refusing to send credentials without TLS")
		}
		if err := c.Auth(smtp.PlainAuth("", n.username, n.password, n.host)); err != nil {
			return fmt.Errorf("auth: %w", err)
		}
	}
	if err := c.Mail(n.from.Address); err != nil {
		return err
	}
	rcpt := make([]string, 0, len(n.to))
	for _, a := range n.to {
		if err := c.Rcpt(a.Address); err != nil {
			return err
		}
		rcpt = append(rcpt, a.String())
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	msg := "From: " + sanitizeHeader(n.from.String()) + "\r\n" +
		"To: " + sanitizeHeader(strings.Join(rcpt, ", ")) + "\r\n" +
		"Subject: " + sanitizeHeader(mimeSubject(m.Subject)) + "\r\n" +
		"Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n" +
		"Content-Transfer-Encoding: 8bit\r\n\r\n" +
		strings.ReplaceAll(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\n", "\r\n") + "\r\n"
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func mimeSubject(s string) string {
	return mimeQ(s)
}
