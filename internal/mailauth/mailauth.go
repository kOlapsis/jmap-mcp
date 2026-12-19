// Package mailauth is the OAuth client of the mail server: discovery, registration and tokens.
package mailauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/oauth2"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
	"github.com/kOlapsis/jmap-mcp/internal/netguard"
)

// JMAP OAuth scopes advertised by Stalwart and other JMAP servers.
const (
	MailScope      = "urn:ietf:params:oauth:scope:mail"
	CalendarsScope = "urn:ietf:params:oauth:scope:calendars"
	ContactsScope  = "urn:ietf:params:oauth:scope:contacts"
)

// Meta is RFC 8414 metadata plus the device endpoint (RFC 8628).
type Meta struct {
	oauthex.AuthServerMeta
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint,omitempty"`
}

// Server is a discovered mail server.
type Server struct {
	SessionURL string
	// Resource and ResourceScopes come from the JMAP host's RFC 9728 metadata when it names its own origin.
	Resource       string
	ResourceScopes []string
	Meta           *Meta
}

// Registration is this program's client registration at one authorization server.
type Registration struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty"`
	AuthMethod   string   `json:"auth_method"`
	RedirectURIs []string `json:"redirect_uris"`
	Static       bool     `json:"static,omitempty"`
	GrantTypes   []string `json:"grant_types,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
}

// SetStaticScopes records the optional permissions declared for a static client.
func (r *Registration) SetStaticScopes(calendars, contacts bool) {
	r.Scopes = nil
	if calendars {
		r.Scopes = append(r.Scopes, CalendarsScope)
	}
	if contacts {
		r.Scopes = append(r.Scopes, ContactsScope)
	}
}

// NewRegistration describes an operator's static client; no method means none, or client_secret_basic with a secret.
func NewRegistration(clientID, secret, method, redirectURI string) *Registration {
	if method == "" {
		method = "none"
		if secret != "" {
			method = "client_secret_basic"
		}
	}
	return &Registration{ClientID: strings.TrimSpace(clientID), ClientSecret: secret, AuthMethod: method, RedirectURIs: []string{redirectURI}}
}

// DeviceGrant is the device authorization grant type (RFC 8628).
const DeviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

// AllowsDevice reports whether the client may use the device flow; unknown grants are assumed to allow it.
func (r *Registration) AllowsDevice() bool {
	return len(r.GrantTypes) == 0 || slices.Contains(r.GrantTypes, DeviceGrant)
}

// Env bundles the guarded HTTP client used for every request to mail servers.
type Env struct {
	HTTP     *http.Client
	Net      netguard.Options
	Resolver jmapc.Resolver
	// PinnedURL is the only JMAP session URL this bridge connects to, "" when not pinned.
	PinnedURL string
	// pinnedHost is the host name of PinnedURL, pinnedKey its normalized form.
	pinnedHost string
	pinnedKey  sessionKey
}

// NewEnv returns an Env enforcing the network policy.
func NewEnv(n netguard.Options, pin *url.URL) *Env {
	if pin == nil {
		return &Env{HTTP: n.Client(30 * time.Second), Net: n, Resolver: net.DefaultResolver}
	}
	pinnedHost := pin.Hostname()
	hc := n.WithPrivateHost(pinnedHost).Client(30 * time.Second)
	hc.Transport = asciiHostsOnly{hc.Transport}
	checkRedirect := hc.CheckRedirect
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// A redirect from the pinned host must stay on it, so the pinned server can't send the bridge
		// elsewhere. Redirects from other hosts, such as an authorization server's, keep the usual policy.
		if strings.EqualFold(via[len(via)-1].URL.Hostname(), pinnedHost) && !strings.EqualFold(req.URL.Hostname(), pinnedHost) {
			return fmt.Errorf("%w: redirect from the pinned host to %s", netguard.ErrBlocked, req.URL.Hostname())
		}
		return checkRedirect(req, via)
	}
	return &Env{HTTP: hc, Net: n, Resolver: net.DefaultResolver, PinnedURL: pin.String(), pinnedHost: pinnedHost, pinnedKey: urlKey(pin)}
}

// asciiHostsOnly refuses requests to non-ASCII host names. net/http maps such a name to its ASCII form
// before dialing, so it could reach the pinned host while the host comparisons here see a different name.
type asciiHostsOnly struct{ http.RoundTripper }

func (t asciiHostsOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	if host := req.URL.Hostname(); strings.ContainsFunc(host, func(r rune) bool { return r >= 0x80 }) {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, fmt.Errorf("%w: non-ASCII host name %s", netguard.ErrBlocked, host)
	}
	return t.RoundTripper.RoundTrip(req)
}

// PinnedHost returns the host name of the pinned JMAP server, "" when not pinned.
func (e *Env) PinnedHost() string { return e.pinnedHost }

// Context carries the guarded HTTP client for golang.org/x/oauth2.
func (e *Env) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, e.HTTP)
}

// Discover finds the JMAP session and the authorization server for an email address, or the pinned ones;
// the email is ignored when the bridge is pinned.
func (e *Env) Discover(ctx context.Context, email string) (*Server, error) {
	sessionURL := e.PinnedURL
	if sessionURL == "" {
		var err error
		if sessionURL, err = jmapc.DiscoverSession(ctx, e.HTTP, e.Resolver, email); err != nil {
			return nil, err
		}
	}
	meta, prm, err := e.discoverAuthServer(ctx, sessionURL)
	if err != nil {
		return nil, err
	}
	su, _ := url.Parse(sessionURL)
	iu, err := url.Parse(meta.Issuer)
	if err != nil || !SameSite(su.Hostname(), iu.Hostname()) {
		return nil, fmt.Errorf("the JMAP server %s and the authorization server %s it names are not under the same domain", su.Hostname(), meta.Issuer)
	}
	srv := &Server{SessionURL: sessionURL, Meta: meta}
	if prm != nil && sameOrigin(prm.Resource, su) {
		srv.Resource, srv.ResourceScopes = prm.Resource, prm.ScopesSupported
	}
	return srv, nil
}

// Serves reports whether the bridge may connect to the server of sessionURL: any one unless pinned.
func (e *Env) Serves(sessionURL string) bool {
	if e.PinnedURL == "" {
		return true
	}
	key, ok := normalizeURL(sessionURL)
	return ok && key == e.pinnedKey
}

// normalizeURL returns the urlKey of raw; ok is false for URLs that cannot name a JMAP session.
func normalizeURL(raw string) (key sessionKey, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil || u.Hostname() == "" ||
		strings.Contains(raw, "#") {
		return sessionKey{}, false
	}
	return urlKey(u), true
}

// sessionKey identifies a session URL up to the case of scheme and host, a default or empty port and a trailing slash.
type sessionKey struct{ scheme, host, port, path string }

// urlKey returns the sessionKey of u.
func urlKey(u *url.URL) sessionKey {
	k := sessionKey{strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port(), strings.TrimSuffix(u.EscapedPath(), "/")}
	if k.port == defaultPorts[k.scheme] {
		k.port = ""
	}
	return k
}

var defaultPorts = map[string]string{"https": "443", "http": "80"}

// AccountAddress returns the address to store an account under: the session's username when
// it is an email address, otherwise fallback.
func AccountAddress(username, fallback string) (string, error) {
	local, domain, ok := strings.Cut(username, "@")
	if ok && local != "" && domain != "" && !strings.Contains(domain, "@") && !strings.ContainsFunc(username, unicode.IsSpace) {
		return strings.ToLower(username), nil
	}
	if fallback == "" {
		return "", errors.New("the mail server did not name the account's address")
	}
	return fallback, nil
}

// SameSite reports whether two host names share their registrable domain (eTLD+1).
// A JMAP host may only send its users to an authorization server of the same domain,
// otherwise it could collect the tokens another server issues.
func SameSite(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSuffix(a, ".")), strings.ToLower(strings.TrimSuffix(b, "."))
	if a == b {
		return true
	}
	da, err1 := publicsuffix.EffectiveTLDPlusOne(a)
	db, err2 := publicsuffix.EffectiveTLDPlusOne(b)
	return err1 == nil && err2 == nil && da == db
}

// DiscoverAuthServer finds the authorization server protecting a session URL:
// RFC 9728 resource metadata first, then RFC 8414 and OpenID discovery on the same origin.
func (e *Env) DiscoverAuthServer(ctx context.Context, sessionURL string) (*Meta, error) {
	m, _, err := e.discoverAuthServer(ctx, sessionURL)
	return m, err
}

func (e *Env) discoverAuthServer(ctx context.Context, sessionURL string) (*Meta, *oauthex.ProtectedResourceMetadata, error) {
	u, err := url.Parse(sessionURL)
	if err != nil {
		return nil, nil, err
	}
	var issuers []string
	prm, _ := e.protectedResource(ctx, sessionURL)
	if prm != nil {
		issuers = append(issuers, prm.AuthorizationServers[0])
	}
	if origin := u.Scheme + "://" + u.Host; !slices.Contains(issuers, origin) {
		issuers = append(issuers, origin)
	}
	var errs []error
	for _, iss := range issuers {
		m, err := e.authServerMeta(ctx, iss)
		if err == nil {
			return m, prm, nil
		}
		errs = append(errs, err)
	}
	return nil, nil, fmt.Errorf("no OAuth authorization server found for %s: %w", u.Host, errors.Join(errs...))
}

// sameOrigin reports whether resource is an https URL on the origin of the JMAP session.
func sameOrigin(resource string, session *url.URL) bool {
	ru, err := url.Parse(resource)
	return err == nil && ru.Scheme == "https" && ru.User == nil && ru.RawQuery == "" && ru.Fragment == "" &&
		strings.EqualFold(ru.Host, session.Host)
}

// protectedResource returns the RFC 9728 metadata of the JMAP host, or nil when it names no authorization server.
func (e *Env) protectedResource(ctx context.Context, sessionURL string) (*oauthex.ProtectedResourceMetadata, error) {
	su, err := url.Parse(sessionURL)
	if err != nil {
		return nil, err
	}
	var metaURLs []string
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sessionURL, nil)
	if err != nil {
		return nil, err
	}
	if resp, err := e.HTTP.Do(req); err == nil {
		resp.Body.Close()
		if challenges, err := oauthex.ParseWWWAuthenticate(resp.Header.Values("WWW-Authenticate")); err == nil {
			for _, c := range challenges {
				if ref := c.Params["resource_metadata"]; ref != "" {
					if mu, err := resp.Request.URL.Parse(ref); err == nil {
						metaURLs = append(metaURLs, mu.String())
					}
				}
			}
		}
	}
	metaURLs = append(metaURLs, su.Scheme+"://"+su.Host+"/.well-known/oauth-protected-resource")
	for _, mu := range metaURLs {
		var prm oauthex.ProtectedResourceMetadata
		if e.getJSON(ctx, mu, &prm) == nil && len(prm.AuthorizationServers) > 0 {
			return &prm, nil
		}
	}
	return nil, nil
}

func (e *Env) authServerMeta(ctx context.Context, issuer string) (*Meta, error) {
	iu, err := url.Parse(issuer)
	if err != nil {
		return nil, err
	}
	path := strings.TrimSuffix(iu.Path, "/")
	candidates := []string{
		iu.Scheme + "://" + iu.Host + "/.well-known/oauth-authorization-server" + path,
		iu.Scheme + "://" + iu.Host + path + "/.well-known/openid-configuration",
	}
	var errs []error
	for _, c := range candidates {
		m := &Meta{}
		if err := e.getJSON(ctx, c, m); err != nil {
			errs = append(errs, err)
			continue
		}
		if strings.TrimSuffix(m.Issuer, "/") != strings.TrimSuffix(issuer, "/") {
			errs = append(errs, fmt.Errorf("%s: issuer %q does not match %q", c, m.Issuer, issuer))
			continue
		}
		if !slices.Contains(m.CodeChallengeMethodsSupported, "S256") {
			errs = append(errs, fmt.Errorf("%s: PKCE S256 is not supported", issuer))
			continue
		}
		for _, ep := range []string{m.AuthorizationEndpoint, m.TokenEndpoint} {
			if err := e.Net.CheckURL(ep); err != nil {
				return nil, err
			}
		}
		for _, ep := range []string{m.RegistrationEndpoint, m.DeviceAuthorizationEndpoint} {
			if ep != "" {
				if err := e.Net.CheckURL(ep); err != nil {
					return nil, err
				}
			}
		}
		return m, nil
	}
	return nil, errors.Join(errs...)
}

func (e *Env) getJSON(ctx context.Context, u string, out any) error {
	if err := e.Net.CheckURL(u); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// ErrNoRegistration means the authorization server has no registration endpoint (RFC 7591).
var ErrNoRegistration = errors.New("does not support dynamic client registration")

// Register registers a client dynamically (RFC 7591). A confidential registration
// falls back to a public PKCE client when the server only allows anonymous public clients.
func (e *Env) Register(ctx context.Context, m *Meta, name string, redirectURIs []string, confidential bool, resourceScopes ...string) (*Registration, error) {
	if m.RegistrationEndpoint == "" {
		return nil, fmt.Errorf("the authorization server %s %w", m.Issuer, ErrNoRegistration)
	}
	scopes := Scopes(m, resourceScopes)
	base := []string{"authorization_code", "refresh_token"}
	methods := []string{"none"}
	if confidential {
		methods = []string{"client_secret_basic", "client_secret_post", "none"}
	}
	if m.DeviceAuthorizationEndpoint == "" || confidential {
		return e.register(ctx, m, name, redirectURIs, scopes, methods, base)
	}
	reg, err := e.register(ctx, m, name, redirectURIs, scopes, methods, append(slices.Clone(base), DeviceGrant))
	var regErr *oauthex.ClientRegistrationError
	if errors.As(err, &regErr) && regErr.ErrorCode == "invalid_client_metadata" {
		return e.register(ctx, m, name, redirectURIs, scopes, methods, base)
	}
	return reg, err
}

func (e *Env) register(ctx context.Context, m *Meta, name string, redirectURIs, scopes, methods, grants []string) (*Registration, error) {
	var errs []error
	for _, method := range methods {
		if len(m.TokenEndpointAuthMethodsSupported) > 0 && !slices.Contains(m.TokenEndpointAuthMethodsSupported, method) {
			continue
		}
		resp, err := oauthex.RegisterClient(ctx, m.RegistrationEndpoint, &oauthex.ClientRegistrationMetadata{
			RedirectURIs:            redirectURIs,
			TokenEndpointAuthMethod: method,
			GrantTypes:              grants,
			ResponseTypes:           []string{"code"},
			ClientName:              name,
			ClientURI:               "https://github.com/kOlapsis/jmap-mcp",
			Scope:                   strings.Join(scopes, " "),
		}, e.HTTP)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", method, err))
			continue
		}
		if method != "none" && resp.ClientSecret == "" {
			errs = append(errs, fmt.Errorf("%s: no client secret issued", method))
			continue
		}
		granted := grants
		if len(resp.GrantTypes) > 0 {
			granted = resp.GrantTypes
		}
		if resp.Scope != "" {
			scopes = strings.Fields(resp.Scope)
		}
		return &Registration{ClientID: resp.ClientID, ClientSecret: resp.ClientSecret, AuthMethod: method, RedirectURIs: redirectURIs, GrantTypes: granted, Scopes: scopes}, nil
	}
	return nil, fmt.Errorf("dynamic client registration refused: %w", errors.Join(errs...))
}

// StaticClient validates a client declared by the operator for server (an email address or a JMAP session URL, only the pinned URL when pinned) and returns the metadata of its authorization server.
func (e *Env) StaticClient(ctx context.Context, server string, r *Registration) (*Meta, error) {
	switch {
	case r.ClientID == "":
		return nil, errors.New("the client ID is required")
	case r.AuthMethod != "none" && r.AuthMethod != "client_secret_basic" && r.AuthMethod != "client_secret_post":
		return nil, errors.New("unknown client authentication")
	case r.AuthMethod != "none" && r.ClientSecret == "":
		return nil, errors.New("this client authentication needs a secret")
	}
	r.Static = true
	server = strings.TrimSpace(server)
	switch {
	case !e.Serves(server):
		return nil, fmt.Errorf("this bridge is pinned to %s: declare the client for that session URL", e.PinnedURL)
	case e.PinnedURL != "" || strings.Contains(server, "@"):
		// Under a pin, server is the pinned URL: Discover takes the pinned session and checks its authorization
		// server as sign-in will, so a client declared here can't fail later at sign-in.
		srv, err := e.Discover(ctx, server)
		if err != nil {
			return nil, err
		}
		return srv.Meta, nil
	}
	if err := e.Net.CheckURL(server); err != nil {
		return nil, err
	}
	return e.DiscoverAuthServer(ctx, server)
}

// Scopes requests only advertised scopes. The JMAP resource can also advertise its own scopes.
func Scopes(m *Meta, resourceScopes []string) []string {
	var s []string
	for _, want := range []string{"openid", "profile", "email", MailScope, CalendarsScope, ContactsScope, "offline_access"} {
		resourceScope := want == MailScope || want == CalendarsScope || want == ContactsScope
		if slices.Contains(m.ScopesSupported, want) || (resourceScope && slices.Contains(resourceScopes, want)) {
			s = append(s, want)
		}
	}
	return s
}

// ResourceOptions returns the RFC 8707 resource indicator for authorization, device and token requests.
func ResourceOptions(resource string) []oauth2.AuthCodeOption {
	if resource == "" {
		return nil
	}
	return []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("resource", resource)}
}

// AuthConfig also considers scopes advertised by the JMAP host. Older registrations
// have no scope list and must keep working even if the server now offers more.
func AuthConfig(m *Meta, r *Registration, redirectURL string, resourceScopes []string) *oauth2.Config {
	scopes := slices.DeleteFunc(Scopes(m, resourceScopes), func(s string) bool {
		return (s == CalendarsScope || s == ContactsScope) && !slices.Contains(r.Scopes, s)
	})
	style := oauth2.AuthStyleInParams
	if r.AuthMethod == "client_secret_basic" {
		style = oauth2.AuthStyleInHeader
	}
	return &oauth2.Config{
		ClientID:     r.ClientID,
		ClientSecret: r.ClientSecret,
		RedirectURL:  redirectURL,
		Scopes:       scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL:       m.AuthorizationEndpoint,
			TokenURL:      m.TokenEndpoint,
			DeviceAuthURL: m.DeviceAuthorizationEndpoint,
			AuthStyle:     style,
		},
	}
}

// Config builds the oauth2 configuration for a registration.
func Config(m *Meta, r *Registration, redirectURL string) *oauth2.Config {
	return AuthConfig(m, r, redirectURL, nil)
}

// CheckIssuer validates the RFC 9207 iss parameter of an authorization response.
func CheckIssuer(m *Meta, iss string) error {
	if iss == "" {
		if m.AuthorizationResponseIssParameterSupported {
			return errors.New("missing iss parameter in the authorization response")
		}
		return nil
	}
	if strings.TrimSuffix(iss, "/") != strings.TrimSuffix(m.Issuer, "/") {
		return fmt.Errorf("unexpected issuer %q in the authorization response", iss)
	}
	return nil
}

// IDTokenSubject verifies the ID token returned with tok (nonce, issuer, audience) and returns its subject.
// An ID token is required when openid was requested. The token comes straight from the token endpoint
// over TLS, which authenticates it (OpenID Connect Core §3.1.3.7).
func IDTokenSubject(m *Meta, tok *oauth2.Token, cfg *oauth2.Config, nonce string) (string, error) {
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		if slices.Contains(cfg.Scopes, "openid") {
			return "", errors.New("the authorization server returned no id_token")
		}
		return "", nil
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed id_token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("malformed id_token: %w", err)
	}
	var claims struct {
		Issuer   string          `json:"iss"`
		Subject  string          `json:"sub"`
		Audience json.RawMessage `json:"aud"`
		Nonce    string          `json:"nonce"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("malformed id_token: %w", err)
	}
	var aud []string
	if json.Unmarshal(claims.Audience, &aud) != nil {
		var one string
		_ = json.Unmarshal(claims.Audience, &one)
		aud = []string{one}
	}
	switch {
	case claims.Nonce != nonce:
		return "", errors.New("id_token nonce mismatch")
	case strings.TrimSuffix(claims.Issuer, "/") != strings.TrimSuffix(m.Issuer, "/"):
		return "", fmt.Errorf("id_token issuer %q does not match %q", claims.Issuer, m.Issuer)
	case !slices.Contains(aud, cfg.ClientID):
		return "", errors.New("id_token audience mismatch")
	case claims.Subject == "":
		return "", errors.New("id_token without subject")
	}
	return claims.Subject, nil
}

// Renew returns a valid token once the client's token has expired; redeem exchanges a refresh token
// at the authorization server.
type Renew func(redeem func(*oauth2.Token) (*oauth2.Token, error)) (*oauth2.Token, error)

// Client returns a JMAP client whose token refreshes transparently, through renew when it is not nil.
func (e *Env) Client(cfg *oauth2.Config, tok *oauth2.Token, sessionURL string, renew Renew) *jmapc.Client {
	src := &renewingSource{cfg: cfg, ctx: e.Context(context.Background()), renew: renew, tok: tok}
	return &jmapc.Client{
		HTTP:       &http.Client{Timeout: e.HTTP.Timeout, CheckRedirect: e.HTTP.CheckRedirect, Transport: &BearerTransport{Source: src, Base: e.HTTP.Transport, OnlyHost: e.pinnedHost}},
		SessionURL: sessionURL,
	}
}

// BearerTransport adds the token to requests, except after a redirect to another host,
// unlike oauth2.Transport which would hand the token to whatever host a server redirects to.
type BearerTransport struct {
	Source   oauth2.TokenSource
	Base     http.RoundTripper
	OnlyHost string // requests to any other host are refused before a token is attached
}

// RoundTrip implements http.RoundTripper.
func (t *BearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.OnlyHost != "" && !strings.EqualFold(req.URL.Hostname(), t.OnlyHost) {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, fmt.Errorf("%w: %s is not the pinned host %s", netguard.ErrBlocked, req.URL.Hostname(), t.OnlyHost)
	}
	first := req
	for first.Response != nil && first.Response.Request != nil {
		first = first.Response.Request
	}
	if !strings.EqualFold(first.URL.Host, req.URL.Host) {
		return t.Base.RoundTrip(req)
	}
	tok, err := t.Source.Token()
	if err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	r := req.Clone(req.Context())
	tok.SetAuthHeader(r)
	return t.Base.RoundTrip(r)
}

type renewingSource struct {
	cfg   *oauth2.Config
	ctx   context.Context
	renew Renew

	mu  sync.Mutex
	tok *oauth2.Token
}

func (s *renewingSource) Token() (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tok.Valid() {
		return s.tok, nil
	}
	var t *oauth2.Token
	var err error
	if s.renew != nil {
		t, err = s.renew(s.redeem)
	} else {
		t, err = s.redeem(s.tok)
	}
	if err != nil {
		return nil, err
	}
	s.tok = t
	return t, nil
}

// redeem reports a failed exchange as ErrUnauthorized; errors of renew itself, such as a busy
// database, are not a reason to reconnect the account.
func (s *renewingSource) redeem(t *oauth2.Token) (*oauth2.Token, error) {
	t, err := s.cfg.TokenSource(s.ctx, t).Token()
	if err != nil {
		return nil, fmt.Errorf("%w (%w)", jmapc.ErrUnauthorized, err)
	}
	return t, nil
}
