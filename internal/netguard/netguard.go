// Package netguard limits where outbound connections made on behalf of users
// (webhooks, TLS probes, RDAP) may go. It is the SSRF mitigation: the check
// runs on the resolved IP at connect time, so DNS rebinding and redirects
// cannot bypass it.
package netguard

import (
	"errors"
	"net"
	"net/http"
	"syscall"
	"time"
)

// ErrBlocked is returned when a destination address is not allowed.
var ErrBlocked = errors.New("destination address is not allowed (private, loopback or link-local); see EXPIRIVO_ALLOW_PRIVATE_TARGETS")

// IsBlocked reports whether ip is a non-public address.
func IsBlocked(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast()
}

// Dialer returns a net.Dialer that refuses non-public destinations unless
// allowPrivate is true.
func Dialer(allowPrivate bool, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if !allowPrivate {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || IsBlocked(ip) {
				return ErrBlocked
			}
			return nil
		}
	}
	return d
}

// HTTPClient returns a client using the guarded dialer. No proxy from the
// environment is used (a proxy would see, and could redirect, the target).
func HTTPClient(allowPrivate bool, timeout time.Duration) *http.Client {
	d := Dialer(allowPrivate, 10*time.Second)
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second, MaxIdleConns: 2,
		},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}
