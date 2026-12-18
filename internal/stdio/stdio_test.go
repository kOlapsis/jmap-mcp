package stdio

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
	"golang.org/x/oauth2"

	"github.com/kOlapsis/jmap-mcp/internal/config"
	"github.com/kOlapsis/jmap-mcp/internal/mailauth"
	"github.com/kOlapsis/jmap-mcp/internal/netguard"
	"github.com/kOlapsis/jmap-mcp/internal/store"
)

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"report.pdf":       "report.pdf",
		"../../etc/passwd": "passwd",
		`C:\Users\x\a.txt`: "a.txt",
		"":                 "attachment",
		"..":               "attachment",
		"a:b*c?.txt":       "a_b_c_.txt",
		"new\nline.txt":    "new_line.txt",
	} {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
	long := safeName(strings.Repeat("é", 200) + ".pdf")
	if len(long) > 120 || !strings.HasSuffix(long, ".pdf") {
		t.Errorf("long name not shortened: %d bytes", len(long))
	}
}

func TestPinnedManager(t *testing.T) {
	keyring.MockInit()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"capabilities":{"urn:ietf:params:jmap:core":{},"urn:ietf:params:jmap:mail":{}},"accounts":{"A":{"name":"Bob@Pinned.Example","isPersonal":true}},
			"primaryAccounts":{"urn:ietf:params:jmap:mail":"A"},"username":"Bob@Pinned.Example","state":"s","apiUrl":"https://pinned.example/jmap/"}`)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	pin := "https://pinned.example/jmap/session"
	cfg := &config.Config{DataDir: t.TempDir(), Pin: mustURL(pin),
		Net: netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{"pinned.example:443": u.Host}}}
	m, err := newManager(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.env.PinnedURL != pin {
		t.Fatalf("pin %q, want %q", m.env.PinnedURL, pin)
	}

	// The account is stored under the address the session names, not the one the caller typed.
	email, err := m.finish(context.Background(), "robert@elsewhere.example", &mailauth.Server{SessionURL: pin}, &store.Host{Meta: &mailauth.Meta{}, Registration: &mailauth.Registration{AuthMethod: "none"}}, &oauth2.Token{AccessToken: "at"})
	if err != nil || email != "bob@pinned.example" {
		t.Fatalf("finish: %q %v", email, err)
	}
	accounts, err := m.st.Accounts(context.Background(), store.LocalUser)
	if err != nil || len(accounts) != 1 || accounts[0].Email != "bob@pinned.example" {
		t.Fatalf("stored accounts: %v %+v", err, accounts)
	}
}

// A pinned sign-in has no typed address to fall back on, so a session that names none is refused.
func TestPinnedFinishNeedsAnAddress(t *testing.T) {
	keyring.MockInit()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"capabilities":{"urn:ietf:params:jmap:core":{},"urn:ietf:params:jmap:mail":{}},"accounts":{"A":{"name":"bob","isPersonal":true}},
			"primaryAccounts":{"urn:ietf:params:jmap:mail":"A"},"username":"bob","state":"s","apiUrl":"https://pinned.example/jmap/"}`)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	pin := "https://pinned.example/jmap/session"
	m, err := newManager(&config.Config{DataDir: t.TempDir(), Pin: mustURL(pin),
		Net: netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{"pinned.example:443": u.Host}}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	_, err = m.finish(context.Background(), "", &mailauth.Server{SessionURL: pin}, &store.Host{Meta: &mailauth.Meta{}, Registration: &mailauth.Registration{AuthMethod: "none"}}, &oauth2.Token{AccessToken: "at"})
	if err == nil || !strings.Contains(err.Error(), "did not name the account's address") {
		t.Fatalf("finish: %v", err)
	}
	if accounts, _ := m.st.Accounts(context.Background(), store.LocalUser); len(accounts) != 0 {
		t.Fatalf("stored accounts: %+v", accounts)
	}
}

// TestPinnedConnectIgnoresTheAddress checks that a pinned sign-in neither sends nor names a submitted address.
func TestPinnedConnectIgnoresTheAddress(t *testing.T) {
	keyring.MockInit()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/oauth-authorization-server" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"issuer":"https://pinned.example","authorization_endpoint":"https://pinned.example/authorize",
			"token_endpoint":"https://pinned.example/token","code_challenge_methods_supported":["S256"]}`)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	cfg := &config.Config{DataDir: t.TempDir(), Pin: mustURL("https://pinned.example/jmap/session"),
		Net: netguard.Options{InsecureTLS: true, Resolve: map[string]string{"pinned.example:443": u.Host}}}
	m, err := newManager(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.env.Resolver = failResolver{t}
	reg := &mailauth.Registration{ClientID: "local", AuthMethod: "none", Static: true}
	if err := m.st.SaveHost(context.Background(), "https://pinned.example", hostKind, &store.Host{Meta: &mailauth.Meta{}, Registration: reg}); err != nil {
		t.Fatal(err)
	}
	var authURL string
	m.browser = func(u string) error { authURL = u; return fmt.Errorf("no browser") }

	msg, err := m.Connect(context.Background(), "robert@elsewhere.example", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "sign in to pinned.example") || strings.Contains(msg, "robert") {
		t.Errorf("message: %s", msg)
	}
	if q, _ := url.Parse(authURL); !strings.HasPrefix(authURL, "https://pinned.example/authorize?") || q.Query().Has("login_hint") {
		t.Errorf("authorization URL: %s", authURL)
	}
}

// failResolver fails the test when the manager looks up an email domain.
type failResolver struct{ t *testing.T }

func (r failResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	r.t.Error("a pinned manager must not discover the JMAP server")
	return "", nil, fmt.Errorf("unexpected lookup")
}

func TestDeviceFlowAvailable(t *testing.T) {
	withDevice := &mailauth.Meta{DeviceAuthorizationEndpoint: "https://mail.example.test/auth/device"}
	for _, c := range []struct {
		host *store.Host
		want bool
	}{
		{&store.Host{Meta: withDevice, Registration: &mailauth.Registration{GrantTypes: []string{"authorization_code", "refresh_token", mailauth.DeviceGrant}}}, true},
		{&store.Host{Meta: withDevice, Registration: &mailauth.Registration{GrantTypes: []string{"authorization_code", "refresh_token"}}}, false},
		{&store.Host{Meta: withDevice, Registration: &mailauth.Registration{Static: true}}, true},
		{&store.Host{Meta: &mailauth.Meta{}, Registration: &mailauth.Registration{}}, false},
	} {
		if got := deviceFlowAvailable(c.host); got != c.want {
			t.Errorf("deviceFlowAvailable(%+v) = %v, want %v", c.host.Registration, got, c.want)
		}
	}
}

func TestPinnedIgnoresOtherServers(t *testing.T) {
	keyring.MockInit()
	const pin = "https://pinned.example/jmap/session"
	for _, c := range []struct {
		name string
		pin  string
		want []string
	}{
		{"unpinned", "", []string{"bob@other.example", "bob@pinned.example"}},
		{"pinned", pin, []string{"bob@pinned.example"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, err := newManager(&config.Config{DataDir: t.TempDir(), Pin: mustURL(c.pin)}, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			ctx := context.Background()
			host := &store.Host{Meta: &mailauth.Meta{}, Registration: &mailauth.Registration{AuthMethod: "none"}}
			for _, a := range []*store.Account{
				{Email: "bob@pinned.example", Issuer: "https://pinned.example", SessionURL: pin},
				{Email: "bob@other.example", Issuer: "https://other.example", SessionURL: "https://other.example/.well-known/jmap"},
			} {
				// Only an unpinned manager stores the other host, so a pinned one fails here unless it skips that account.
				if a.Issuer == "https://pinned.example" || c.pin == "" {
					if err := m.st.SaveHost(ctx, a.Issuer, hostKind, host); err != nil {
						t.Fatal(err)
					}
				}
				a.UserID, a.Token = store.LocalUser, &oauth2.Token{AccessToken: "at"}
				if _, err := m.st.SaveAccount(ctx, a); err != nil {
					t.Fatal(err)
				}
			}
			accts, err := m.Accounts(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, a := range accts {
				got = append(got, a.Email)
			}
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Fatalf("accounts %v, want %v", got, c.want)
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
