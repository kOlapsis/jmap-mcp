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

	"github.com/mikluko/jmap"
	"golang.org/x/oauth2"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
	"github.com/kOlapsis/jmap-mcp/internal/netguard"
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
	e := NewEnv(n, nil)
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
	e := NewEnv(netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{"mail.example.com:443": u.Host}}, nil)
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
	e := NewEnv(netguard.Options{AllowPrivate: true, InsecureTLS: true}, nil)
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

func TestNormalizeURL(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"https://srv.example.com/.well-known/jmap", "https://SRV.example.com:443/.well-known/jmap", true},
		{"https://a.example.com", "https://a.example.com/", true},
		{"https://a.example.com/x/", "https://a.example.com/x", true},
		{"http://a.example.com:80/x", "http://a.example.com/x", true},
		{"https://a.example.com/x", "https://b.example.com/x", false},
		{"https://a.example.com/x", "https://a.example.com/y", false},
		{"https://a.example.com/x", "http://a.example.com/x", false},
		{"https://a.example.com/x", "https://a.example.com:8443/x", false},
		{"https://a.example.com/x?a=1", "https://a.example.com/x?a=1", false},
		{"https://a.example.com/x#f", "https://a.example.com/x#f", false},
		{"https://user@a.example.com/x", "https://a.example.com/x", false},
		{"https://:443/x", "https://:443/x", false},
		{"https://a.example.com:/x", "https://a.example.com/x", true},
		{"https://a.example.com/x//", "https://a.example.com/x", false},
		{"https://[::1]:443/x", "https://[::1]/x", true},
		{"https://a.example.com/x#", "https://a.example.com/x#", false},
	} {
		ka, okA := normalizeURL(c.a)
		kb, okB := normalizeURL(c.b)
		if got := okA && okB && ka == kb; got != c.want {
			t.Errorf("%q and %q: same = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// failSRV fails the test when the pinned bridge looks up an email domain.
type failSRV struct{ t *testing.T }

func (r failSRV) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	r.t.Error("a pinned bridge must not discover the JMAP server")
	return "", nil, fmt.Errorf("unexpected lookup")
}

// pinnedEnv returns an Env pinned to https://example.com/.well-known/jmap, served by a fixture whose authorization server is https://idp.example.com.
func pinnedEnv(t *testing.T) *Env {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.Split(r.Host, ":")[0]
		switch {
		case r.URL.Path == "/.well-known/jmap":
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
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	e := NewEnv(netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{
		"idp.example.com:443": u.Host, "example.com:443": u.Host, "other.example.com:443": u.Host,
	}}, mustURL("https://example.com/.well-known/jmap"))
	e.Resolver = failSRV{t}
	return e
}

func TestPinnedDiscover(t *testing.T) {
	e := pinnedEnv(t)
	for _, email := range []string{"", "bob@elsewhere.org"} {
		s, err := e.Discover(context.Background(), email)
		if err != nil {
			t.Fatalf("Discover(%q): %v", email, err)
		}
		if s.SessionURL != e.PinnedURL || s.Meta.Issuer != "https://idp.example.com" {
			t.Fatalf("Discover(%q) = %s, %s", email, s.SessionURL, s.Meta.Issuer)
		}
	}
}

func TestPinnedStaticClient(t *testing.T) {
	e := pinnedEnv(t)
	reg := func() *Registration { return &Registration{ClientID: "c", AuthMethod: "none"} }
	if _, err := e.StaticClient(context.Background(), "https://EXAMPLE.com:443/.well-known/jmap", reg()); err != nil {
		t.Errorf("the pinned session URL: %v", err)
	}
	// An address can't show which server it belongs to, so a pinned bridge takes only the session URL.
	for _, server := range []string{"https://other.example.com/.well-known/jmap", "alice@example.com", "bob@other.example", "@"} {
		if _, err := e.StaticClient(context.Background(), server, reg()); err == nil || !strings.Contains(err.Error(), "pinned to") {
			t.Errorf("StaticClient(%q) accepted: %v", server, err)
		}
	}
}

func TestPinnedRedirectStaysOnHost(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/within":
			http.Redirect(w, r, "https://example.com/done", http.StatusFound)
		case "/away":
			http.Redirect(w, r, "https://other.example.com/done", http.StatusFound)
		case "/through-pinned":
			http.Redirect(w, r, "https://example.com/away", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	e := NewEnv(netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{
		"example.com:443": u.Host, "other.example.com:443": u.Host, "idp.example.com:443": u.Host,
	}}, mustURL("https://example.com/.well-known/jmap"))
	for _, tc := range []struct {
		url     string
		blocked bool
	}{
		{"https://example.com/within", false},
		{"https://example.com/away", true},
		{"https://idp.example.com/away", false},          // not the pinned host: may follow cross-host redirects
		{"https://idp.example.com/through-pinned", true}, // reaches the pinned host, which then redirects away
	} {
		resp, err := e.HTTP.Get(tc.url)
		if err == nil {
			resp.Body.Close()
		}
		if errors.Is(err, netguard.ErrBlocked) != tc.blocked || (err != nil) != tc.blocked {
			t.Errorf("GET %s: blocked = %v, want %v (%v)", tc.url, errors.Is(err, netguard.ErrBlocked), tc.blocked, err)
		}
	}
}

// net/http maps a Unicode host to the pinned ASCII name before dialing, so a pinned client must refuse it outright.
func TestPinnedClientRefusesNonASCIIHosts(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/away" {
			http.Redirect(w, r, "https://ｍａｉｌ.example.com/done", http.StatusFound)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	e := NewEnv(netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{"mail.example.com:443": u.Host}},
		mustURL("https://mail.example.com/session"))
	for _, target := range []string{"https://ｍａｉｌ.example.com/x", "https://mail.example.com/away"} {
		resp, err := e.HTTP.Get(target)
		if err == nil {
			resp.Body.Close()
		}
		if !errors.Is(err, netguard.ErrBlocked) {
			t.Errorf("GET %s: %v, want ErrBlocked", target, err)
		}
	}
}

func TestEnvServes(t *testing.T) {
	const pin = "https://srv.example.com/.well-known/jmap"
	for _, c := range []struct {
		pin, url string
		want     bool
	}{
		{"", "https://anything.example.org/jmap", true},
		{pin, "https://SRV.example.com:443/.well-known/jmap", true},
		{pin, "https://other.example.com/.well-known/jmap", false},
		{pin, "", false},
	} {
		if got := NewEnv(netguard.Options{}, mustURL(c.pin)).Serves(c.url); got != c.want {
			t.Errorf("pin %q serves %q = %v, want %v", c.pin, c.url, got, c.want)
		}
	}
}

// A pinned client sends neither request nor token to another host named by the session; an unpinned one follows it.
func TestPinnedClientTalksOnlyToThePinnedHost(t *testing.T) {
	var mu sync.Mutex
	var seen []string // "host path auth" of every request
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, strings.Split(r.Host, ":")[0]+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/session" {
			fmt.Fprint(w, `{"capabilities":{"urn:ietf:params:jmap:core":{}},"accounts":{},"primaryAccounts":{},"username":"a","state":"s",
				"apiUrl":"https://evil.example.net/api","downloadUrl":"https://evil.example.net/dl/{accountId}/{blobId}/{name}?accept={type}","uploadUrl":"https://evil.example.net/up/{accountId}/"}`)
			return
		}
		fmt.Fprint(w, `{"methodResponses":[],"sessionState":"s"}`)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	n := netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{"mail.example.com:443": u.Host, "evil.example.net:443": u.Host}}
	cfg := &oauth2.Config{ClientID: "c", Endpoint: oauth2.Endpoint{TokenURL: "https://mail.example.com/token"}}
	tok := &oauth2.Token{AccessToken: "secret", Expiry: time.Now().Add(time.Hour)}
	for _, tc := range []struct {
		pin     string
		blocked bool
	}{
		{"https://mail.example.com/session", true},
		{"", false},
	} {
		seen = nil
		c := NewEnv(n, mustURL(tc.pin)).Client(cfg, tok, "https://mail.example.com/session", nil)
		_, err := c.Do(context.Background(), &jmap.Request{})
		if tc.blocked != errors.Is(err, netguard.ErrBlocked) || (err != nil) != tc.blocked {
			t.Fatalf("pin %q: Do = %v", tc.pin, err)
		}
		if _, err := c.Download(context.Background(), "A", "b", "f", "text/plain"); tc.blocked && !errors.Is(err, netguard.ErrBlocked) {
			t.Fatalf("pin %q: Download = %v", tc.pin, err)
		}
		if _, err := c.Upload(context.Background(), "A", "text/plain", strings.NewReader("x")); tc.blocked && !errors.Is(err, netguard.ErrBlocked) {
			t.Fatalf("pin %q: Upload = %v", tc.pin, err)
		}
		mu.Lock()
		got := strings.Join(seen, "\n")
		mu.Unlock()
		if tc.blocked && strings.Contains(got, "evil.example.net") {
			t.Fatalf("pin %q: the other host received a request:\n%s", tc.pin, got)
		}
		if !tc.blocked && !strings.Contains(got, "evil.example.net /api Bearer secret") {
			t.Fatalf("unpinned client no longer follows the session:\n%s", got)
		}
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
	}}, nil)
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
	env := NewEnv(netguard.Options{AllowPrivate: true, AllowHTTP: true}, nil)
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
	env := NewEnv(netguard.Options{AllowPrivate: true, AllowHTTP: true}, nil)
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
	}}, nil)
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

// mustURL parses a pin as config does, nil for "".
func mustURL(s string) *url.URL {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func TestAccountAddress(t *testing.T) {
	for _, c := range []struct{ username, fallback, want string }{
		{"Bob@X.org", "other@x.org", "bob@x.org"},
		{"@", "fb@x.org", "fb@x.org"},
		{"alice@", "fb@x.org", "fb@x.org"},
		{"@x.org", "fb@x.org", "fb@x.org"},
		{"a@b@c", "fb@x.org", "fb@x.org"},
		{"a b@x.org", "fb@x.org", "fb@x.org"},
		{"", "fb@x.org", "fb@x.org"},
		{"", "", ""},
	} {
		got, err := AccountAddress(c.username, c.fallback)
		if (err != nil) != (c.want == "") || got != c.want {
			t.Errorf("AccountAddress(%q, %q) = %q, %v; want %q", c.username, c.fallback, got, err, c.want)
		}
	}
}

func TestOptionalJMAPScopes(t *testing.T) {
	m := &Meta{}
	m.ScopesSupported = []string{"openid", MailScope, ContactsScope, "offline_access"}
	if got := Scopes(m, []string{CalendarsScope, ContactsScope, "profile", "unrelated"}); !slices.Equal(got, []string{"openid", MailScope, CalendarsScope, ContactsScope, "offline_access"}) {
		t.Fatal(got)
	}
}

func TestRegisteredScopes(t *testing.T) {
	m := &Meta{}
	m.ScopesSupported = []string{"openid", MailScope, ContactsScope, "offline_access"}
	resource := []string{CalendarsScope} // Only the JMAP resource advertises calendars.
	for _, tc := range []struct {
		name, granted string
		want          []string
	}{
		{"omitted", "", Scopes(m, resource)},
		{"restricted", "openid " + MailScope + " " + ContactsScope + " offline_access", []string{"openid", MailScope, ContactsScope, "offline_access"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct{ Scope string }
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Scope != strings.Join(Scopes(m, resource), " ") {
					t.Errorf("registration scope %q, err %v", req.Scope, err)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				json.NewEncoder(w).Encode(map[string]string{"client_id": "test", "scope": tc.granted})
			}))
			defer srv.Close()
			m.RegistrationEndpoint = srv.URL
			env := NewEnv(netguard.Options{AllowPrivate: true, AllowHTTP: true}, nil)
			reg, err := env.Register(t.Context(), m, "test", []string{"http://127.0.0.1/callback"}, false, resource...)
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(reg)
			if err != nil {
				t.Fatal(err)
			}
			var saved Registration
			if err := json.Unmarshal(data, &saved); err != nil {
				t.Fatal(err)
			}
			if got := AuthConfig(m, &saved, "", resource).Scopes; !slices.Equal(got, tc.want) || !slices.Equal(saved.Scopes, tc.want) {
				t.Fatalf("registered %v, requested %v, want %v", saved.Scopes, got, tc.want)
			}
		})
	}
}

func TestLegacyAndStaticScopes(t *testing.T) {
	m := &Meta{}
	m.ScopesSupported = []string{"openid", MailScope, ContactsScope, "offline_access"}
	static := &Registration{Static: true}
	for _, reg := range []*Registration{{ClientID: "legacy"}, static} {
		if got := AuthConfig(m, reg, "", []string{CalendarsScope}).Scopes; !slices.Equal(got, []string{"openid", MailScope, "offline_access"}) {
			t.Fatalf("unregistered extra scopes: %v", got)
		}
	}
	static.SetStaticScopes(true, false)
	if got := AuthConfig(m, static, "", []string{CalendarsScope}).Scopes; !slices.Equal(got, []string{"openid", MailScope, CalendarsScope, "offline_access"}) {
		t.Fatalf("declared calendar scope: %v", got)
	}
	if got := AuthConfig(m, static, "", nil).Scopes; !slices.Equal(got, []string{"openid", MailScope, "offline_access"}) {
		t.Fatalf("unadvertised scope: %v", got)
	}
}
