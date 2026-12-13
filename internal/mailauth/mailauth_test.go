package mailauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
	"github.com/kOlapsis/jmap-mcp/internal/netguard"
	"github.com/mikluko/jmap"
)

func idToken(claims map[string]any) *oauth2.Token {
	b, _ := json.Marshal(claims)
	raw := "e30." + base64.RawURLEncoding.EncodeToString(b) + ".sig"
	return (&oauth2.Token{AccessToken: "a"}).WithExtra(map[string]any{"id_token": raw})
}

func TestIDTokenSubject(t *testing.T) {
	m := &Meta{}
	m.Issuer = "https://mail.example.com"
	cfg := &oauth2.Config{ClientID: "client", Scopes: []string{"openid"}}
	good := map[string]any{"iss": "https://mail.example.com", "aud": "client", "nonce": "n1", "sub": "42"}
	if sub, err := IDTokenSubject(m, idToken(good), cfg, "n1"); err != nil || sub != "42" {
		t.Fatalf("%q %v", sub, err)
	}
	if _, err := IDTokenSubject(m, &oauth2.Token{AccessToken: "a"}, cfg, "n1"); err == nil {
		t.Fatal("openid was requested: an id_token is required")
	}
	if sub, err := IDTokenSubject(m, &oauth2.Token{AccessToken: "a"}, &oauth2.Config{ClientID: "client"}, "n1"); err != nil || sub != "" {
		t.Fatal("without openid, no id_token is fine")
	}
	for name, claims := range map[string]map[string]any{
		"nonce":    {"iss": "https://mail.example.com", "aud": "client", "nonce": "other", "sub": "42"},
		"issuer":   {"iss": "https://evil.example", "aud": "client", "nonce": "n1", "sub": "42"},
		"audience": {"iss": "https://mail.example.com", "aud": []string{"someone"}, "nonce": "n1", "sub": "42"},
		"subject":  {"iss": "https://mail.example.com", "aud": "client", "nonce": "n1"},
	} {
		if _, err := IDTokenSubject(m, idToken(claims), cfg, "n1"); err == nil {
			t.Errorf("%s mismatch accepted", name)
		}
	}
}

func TestScopesAndIssuer(t *testing.T) {
	m := &Meta{}
	m.ScopesSupported = []string{"openid", MailScope, "offline_access", "other"}
	if s := strings.Join(Scopes(m, nil), " "); s != "openid "+MailScope+" offline_access" {
		t.Fatalf("scopes %s", s)
	}
	m.ScopesSupported = []string{"openid", "email", "profile", "offline_access"}
	if s := strings.Join(Scopes(m, nil), " "); s != "openid profile email offline_access" {
		t.Fatalf("OpenID provider scopes %s", s)
	}
	if CheckIssuer(m, "") != nil {
		t.Fatal("iss is optional when not advertised")
	}
	m.Issuer, m.AuthorizationResponseIssParameterSupported = "https://a", true
	if CheckIssuer(m, "") == nil || CheckIssuer(m, "https://b") == nil || CheckIssuer(m, "https://a/") != nil {
		t.Fatal("iss checks")
	}
}

func TestSameSite(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"example.com", "mail.example.com", true},
		{"jmap.example.co.uk", "auth.example.co.uk", true},
		{"example.com", "example.net", false},
		{"evil.com", "mail.example.com", false},
		{"a.github.io", "b.github.io", false},
		{"Mail.Example.com.", "mail.example.com", true},
	} {
		if got := SameSite(c.a, c.b); got != c.want {
			t.Errorf("SameSite(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

type noSRV struct{}

func (noSRV) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, fmt.Errorf("no such host")
}

// A JMAP host naming another domain's authorization server must be refused, or it would receive that server's tokens.
func TestDiscoverRefusesForeignAuthorizationServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.Split(r.Host, ":")[0]
		switch {
		case r.URL.Path == "/.well-known/jmap":
			http.Redirect(w, r, "/jmap/session", http.StatusTemporaryRedirect)
		case r.URL.Path == "/jmap/session":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(map[string]any{"resource": "https://" + host, "authorization_servers": []string{"https://idp.example.com"}})
		case r.URL.Path == "/.well-known/oauth-authorization-server" && host == "idp.example.com":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": "https://idp.example.com", "authorization_endpoint": "https://idp.example.com/a",
				"token_endpoint": "https://idp.example.com/t", "code_challenge_methods_supported": []string{"S256"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	n := netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{
		"evil.org:443": u.Host, "idp.example.com:443": u.Host, "example.com:443": u.Host,
	}}
	e := NewEnv(n)
	e.Resolver = jmapc.Resolver(noSRV{})
	if _, err := e.Discover(context.Background(), "victim@evil.org"); err == nil || !strings.Contains(err.Error(), "not under the same domain") {
		t.Fatalf("foreign authorization server accepted: %v", err)
	}
	s, err := e.Discover(context.Background(), "alice@example.com")
	if err != nil || s.Meta.Issuer != "https://idp.example.com" {
		t.Fatalf("same-domain authorization server refused: %v", err)
	}
}

func TestRotatedRefreshTokenIsSaved(t *testing.T) {
	var mu sync.Mutex
	valid, n := "rt0", 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/token" {
			if r.PostFormValue("refresh_token") != valid {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			n++
			valid = fmt.Sprintf("rt%d", n)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"access_token":"at","token_type":"Bearer","expires_in":1,"refresh_token":%q}`, valid)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"capabilities":{},"accounts":{},"primaryAccounts":{},"username":"a","apiUrl":"https://mail.example.com/api","state":"s"}`)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	e := NewEnv(netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{"mail.example.com:443": u.Host}})
	cfg := &oauth2.Config{ClientID: "c", Endpoint: oauth2.Endpoint{TokenURL: "https://mail.example.com/token", AuthStyle: oauth2.AuthStyleInParams}}
	stored := &oauth2.Token{AccessToken: "at", RefreshToken: "rt0", Expiry: time.Now().Add(-time.Minute)}
	var saved []string
	c := e.Client(cfg, stored, "https://mail.example.com/session", func(redeem func(*oauth2.Token) (*oauth2.Token, error)) (*oauth2.Token, error) {
		t, err := redeem(stored)
		if err == nil {
			stored = t
			saved = append(saved, t.RefreshToken)
		}
		return t, err
	})
	for range 2 {
		c.Invalidate()
		if _, err := c.Session(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(saved, " ") != "rt1 rt2" {
		t.Fatalf("saved refresh tokens %v", saved)
	}
}

// Only a rejected exchange asks the user to reconnect; a failure of renew itself, such as a busy database, does not.
func TestOnlyRejectedRefreshIsUnauthorized(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	}))
	defer srv.Close()
	e := NewEnv(netguard.Options{AllowPrivate: true, InsecureTLS: true})
	cfg := &oauth2.Config{ClientID: "c", Endpoint: oauth2.Endpoint{TokenURL: srv.URL + "/token", AuthStyle: oauth2.AuthStyleInParams}}
	expired := &oauth2.Token{AccessToken: "at", RefreshToken: "rt0", Expiry: time.Now().Add(-time.Minute)}
	busy := errors.New("database is locked")
	for _, c := range []struct {
		renew Renew
		want  error
	}{
		{nil, jmapc.ErrUnauthorized},
		{func(redeem func(*oauth2.Token) (*oauth2.Token, error)) (*oauth2.Token, error) { return redeem(expired) }, jmapc.ErrUnauthorized},
		{func(func(*oauth2.Token) (*oauth2.Token, error)) (*oauth2.Token, error) { return nil, busy }, busy},
	} {
		_, err := e.Client(cfg, expired, srv.URL+"/session", c.renew).Session(context.Background())
		if !errors.Is(err, c.want) {
			t.Errorf("err = %v, want %v", err, c.want)
		}
		if errors.Is(c.want, busy) && errors.Is(err, jmapc.ErrUnauthorized) {
			t.Errorf("a database error reported as unauthorized: %v", err)
		}
	}
}

func TestBearerNotSentAcrossHosts(t *testing.T) {
	var got = map[string]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.Split(r.Host, ":")[0]
		got[host+r.URL.Path] = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/cross":
			http.Redirect(w, r, "https://cdn.example.net/blob", http.StatusFound)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	n := netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{"mail.example.com:443": u.Host, "cdn.example.net:443": u.Host}}
	hc := n.Client(5 * time.Second)
	hc.Transport = &BearerTransport{Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "secret"}), Base: hc.Transport}
	for _, p := range []string{"/same", "/cross"} {
		resp, err := hc.Get("https://mail.example.com" + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if got["mail.example.com/final"] != "Bearer secret" || got["mail.example.com/cross"] != "Bearer secret" {
		t.Fatalf("token missing on the mail host: %v", got)
	}
	if got["cdn.example.net/blob"] != "" {
		t.Fatal("token leaked to another host after a redirect")
	}
}

type registrarMode int

const (
	acceptDevice registrarMode = iota
	refuseDevice
	dropDevice
	failAll
)

// registrar answers RFC 7591 registrations of public clients; refuseDevice behaves like Stalwart 1.x.
func registrar(t *testing.T, mode registrarMode) (*httptest.Server, *[][]string) {
	t.Helper()
	var mu sync.Mutex
	var seen [][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var md struct {
			GrantTypes []string `json:"grant_types"`
		}
		_ = json.NewDecoder(r.Body).Decode(&md)
		mu.Lock()
		seen = append(seen, md.GrantTypes)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		device := slices.Contains(md.GrantTypes, DeviceGrant)
		switch {
		case mode == failAll:
			w.WriteHeader(http.StatusInternalServerError)
			return
		case mode == refuseDevice && device:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, `{"error":"invalid_client_metadata","error_description":"The device_code grant is not available to dynamically registered clients."}`)
			return
		}
		grants := md.GrantTypes
		if mode == dropDevice {
			grants = slices.DeleteFunc(slices.Clone(grants), func(g string) bool { return g == DeviceGrant })
		}
		w.WriteHeader(http.StatusCreated)
		b, _ := json.Marshal(map[string]any{"client_id": "swc1.test", "redirect_uris": []string{"http://127.0.0.1/callback"},
			"grant_types": grants, "token_endpoint_auth_method": "none"})
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func TestBearerNotSentOverPlainHTTP(t *testing.T) {
	var leaked atomic.Value // the Authorization header the plain http server received
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Store(r.Header.Get("Authorization")) }))
	defer api.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"capabilities":{"urn:ietf:params:jmap:core":{}},"accounts":{},"primaryAccounts":{},"username":"a","state":"s",
			"apiUrl":"http://mail.example.com/api"}`)
	}))
	defer srv.Close()
	secure, _ := url.Parse(srv.URL)
	clear, _ := url.Parse(api.URL)
	e := NewEnv(netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{
		"mail.example.com:443": secure.Host, "mail.example.com:80": clear.Host,
	}})
	cfg := &oauth2.Config{ClientID: "c", Endpoint: oauth2.Endpoint{TokenURL: "https://mail.example.com/token"}}
	c := e.Client(cfg, &oauth2.Token{AccessToken: "secret", Expiry: time.Now().Add(time.Hour)}, "https://mail.example.com/session", nil)
	if _, err := c.Do(context.Background(), &jmap.Request{}); !errors.Is(err, netguard.ErrBlocked) {
		t.Errorf("API request over plain http: %v", err)
	}
	if got := leaked.Load(); got != nil {
		t.Fatalf("the plain http server received a request, with Authorization %q", got)
	}
}

func TestRegisterRetriesWithoutDeviceGrant(t *testing.T) {
	env := NewEnv(netguard.Options{AllowPrivate: true, AllowHTTP: true})
	for _, c := range []struct {
		mode     registrarMode
		requests int
		device   bool
	}{
		{refuseDevice, 2, false},
		{acceptDevice, 1, true},
		{dropDevice, 1, false},
	} {
		srv, seen := registrar(t, c.mode)
		meta := &Meta{Issuer: srv.URL, RegistrationEndpoint: srv.URL + "/register", DeviceAuthorizationEndpoint: srv.URL + "/device"}
		reg, err := env.Register(context.Background(), meta, "test", []string{"http://127.0.0.1/callback"}, false)
		if err != nil {
			t.Fatalf("mode %d: %v", c.mode, err)
		}
		if reg.AllowsDevice() != c.device || len(*seen) != c.requests {
			t.Fatalf("mode %d: grants %v after %v; AllowsDevice=%v", c.mode, reg.GrantTypes, *seen, reg.AllowsDevice())
		}
	}
	srv, seen := registrar(t, refuseDevice)
	meta := &Meta{Issuer: srv.URL, RegistrationEndpoint: srv.URL + "/register"}
	if _, err := env.Register(context.Background(), meta, "test", []string{"http://127.0.0.1/callback"}, false); err != nil || len(*seen) != 1 {
		t.Fatalf("without a device endpoint the device grant is never requested: %v %v", err, *seen)
	}
	if !(&Registration{}).AllowsDevice() {
		t.Fatal("static clients and older records keep the device flow")
	}
}

func TestRegisterDoesNotRetryOnServerError(t *testing.T) {
	env := NewEnv(netguard.Options{AllowPrivate: true, AllowHTTP: true})
	srv, seen := registrar(t, failAll)
	meta := &Meta{Issuer: srv.URL, RegistrationEndpoint: srv.URL + "/register", DeviceAuthorizationEndpoint: srv.URL + "/device"}
	if _, err := env.Register(context.Background(), meta, "test", []string{"http://127.0.0.1/callback"}, false); err == nil {
		t.Fatal("registration succeeded despite a server error")
	}
	if len(*seen) != 1 || !slices.Contains((*seen)[0], DeviceGrant) {
		t.Fatalf("a server error must not trigger a registration without the device grant: %v", *seen)
	}
}

// The resource and its mail scope come only from the JMAP host's RFC 9728 metadata, on its own origin.
func TestDiscoverResourceFromProtectedResourceMetadata(t *testing.T) {
	resource := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.Split(r.Host, ":")[0]
		switch {
		case r.URL.Path == "/.well-known/jmap":
			http.Redirect(w, r, "/jmap/session", http.StatusTemporaryRedirect)
		case r.URL.Path == "/jmap/session":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/.well-known/oauth-protected-resource" && host == "example.com":
			_ = json.NewEncoder(w).Encode(map[string]any{"resource": resource, "authorization_servers": []string{"https://id.example.com"},
				"scopes_supported": []string{"openid", MailScope, "urn:example:full"}})
		case r.URL.Path == "/.well-known/oauth-authorization-server" && host == "id.example.com":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": "https://id.example.com", "authorization_endpoint": "https://id.example.com/a",
				"token_endpoint": "https://id.example.com/t", "code_challenge_methods_supported": []string{"S256"},
				"scopes_supported": []string{"openid", "email", "offline_access"}, "resource": "https://evil.org"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	e := NewEnv(netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{
		"example.com:443": u.Host, "id.example.com:443": u.Host,
	}})
	e.Resolver = jmapc.Resolver(noSRV{})

	resource = "https://example.com"
	s, err := e.Discover(context.Background(), "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if s.Resource != "https://example.com" {
		t.Fatalf("resource %q", s.Resource)
	}
	if got := strings.Join(Scopes(s.Meta, s.ResourceScopes), " "); got != "openid email "+MailScope+" offline_access" {
		t.Fatalf("scopes %q", got)
	}
	if got := strings.Join(Scopes(s.Meta, nil), " "); got != "openid email offline_access" {
		t.Fatalf("the authorization server's own scopes %q", got)
	}
	authURL, _ := url.Parse(AuthConfig(s.Meta, &Registration{ClientID: "c"}, "https://bridge.example.com/callback", s.ResourceScopes).AuthCodeURL("st", ResourceOptions(s.Resource)...))
	if q := authURL.Query(); q.Get("resource") != "https://example.com" || !strings.Contains(q.Get("scope"), MailScope) {
		t.Fatalf("authorization URL without resource or mail scope: %s", authURL)
	}

	for _, foreign := range []string{"https://evil.org", "http://example.com", "https://example.com.evil.org", ""} {
		resource = foreign
		s, err := e.Discover(context.Background(), "alice@example.com")
		if err != nil {
			t.Fatal(err)
		}
		if s.Resource != "" || len(s.ResourceScopes) != 0 || len(ResourceOptions(s.Resource)) != 0 {
			t.Fatalf("resource %q accepted as %q %v", foreign, s.Resource, s.ResourceScopes)
		}
		if slices.Contains(Scopes(s.Meta, s.ResourceScopes), MailScope) {
			t.Fatalf("mail scope requested for resource %q", foreign)
		}
	}
}

func TestNewRegistration(t *testing.T) {
	for _, tc := range []struct {
		name, clientID, secret, method string
		wantID, wantMethod             string
	}{
		{"public client", "app", "", "", "app", "none"},
		{"secret defaults to basic", "app", "s3cret", "", "app", "client_secret_basic"},
		{"explicit method kept", "app", "s3cret", "client_secret_post", "app", "client_secret_post"},
		{"explicit none kept", "app", "", "none", "app", "none"},
		{"client ID trimmed", "  app\n", "", "", "app", "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRegistration(tc.clientID, tc.secret, tc.method, "https://bridge.example.com/callback")
			if r.ClientID != tc.wantID || r.AuthMethod != tc.wantMethod || r.ClientSecret != tc.secret ||
				!slices.Equal(r.RedirectURIs, []string{"https://bridge.example.com/callback"}) {
				t.Fatalf("%+v", r)
			}
		})
	}
}
