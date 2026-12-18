// Package netguard builds HTTP clients that refuse to reach private networks.
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Options relaxes the guard. The zero value is the production policy.
type Options struct {
	AllowPrivate bool              // allow loopback, private and link-local destinations
	PrivateHosts []string          // host names (any port, any case) allowed to resolve to non-public addresses
	AllowHTTP    bool              // allow plain http:// URLs (development only)
	InsecureTLS  bool              // skip TLS verification (development only)
	Resolve      map[string]string // "host:port" -> "ip:port" overrides (development only)
}

// WithPrivateHost returns a copy of o that also lets host resolve to non-public addresses.
// The copy has its own PrivateHosts, so the caller's slice is left untouched.
func (o Options) WithPrivateHost(host string) Options {
	o.PrivateHosts = append(slices.Clone(o.PrivateHosts), host)
	return o
}

// ErrBlocked is returned when a destination is refused by the policy.
var ErrBlocked = errors.New("destination not allowed")

const maxRedirects = 5

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// PublicAddr reports whether addr is a globally routable unicast address.
func PublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// CheckURL validates the scheme of an outbound URL.
func (o Options) CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid URL", ErrBlocked)
	}
	if u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: %s", ErrBlocked, raw)
	}
	if u.Scheme == "https" || (u.Scheme == "http" && o.AllowHTTP) {
		return nil
	}
	return fmt.Errorf("%w: only https URLs are accepted (%s)", ErrBlocked, u.Redacted())
}

// privateHost reports whether the host of a "host:port" address may reach non-public addresses.
func (o Options) privateHost(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(o.PrivateHosts, func(h string) bool { return strings.EqualFold(h, host) })
}

// Client returns an HTTP client enforcing the policy on every request, redirect and connection.
func (o Options) Client(timeout time.Duration) *http.Client {
	o.PrivateHosts = slices.Clone(o.PrivateHosts)
	unguarded := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	guarded := unguarded // the same settings, plus the Control hook below
	if !o.AllowPrivate {
		guarded.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !PublicAddr(ap.Addr()) {
				return fmt.Errorf("%w: %s resolves to a non-public address", ErrBlocked, address)
			}
			return nil
		}
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &guarded
			if o.privateHost(addr) {
				d = &unguarded
			}
			if to, ok := o.Resolve[addr]; ok {
				addr = to
			}
			return d.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: o.InsecureTLS}, //nolint:gosec // development option
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &checkedTransport{opts: o, base: tr},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error { // the transport checks the URL
			if len(via) >= maxRedirects {
				return fmt.Errorf("%w: too many redirects", ErrBlocked)
			}
			return nil
		},
	}
}

// checkedTransport runs CheckURL on every request: a JMAP session names URLs that are requested without a redirect.
type checkedTransport struct {
	opts Options
	base http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (t *checkedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.opts.CheckURL(req.URL.String()); err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	return t.base.RoundTrip(req)
}
