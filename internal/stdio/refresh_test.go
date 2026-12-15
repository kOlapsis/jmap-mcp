package stdio

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/kOlapsis/jmap-mcp/internal/config"
	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
	"github.com/kOlapsis/jmap-mcp/internal/mailauth"
	"github.com/kOlapsis/jmap-mcp/internal/netguard"
	"github.com/kOlapsis/jmap-mcp/internal/store"
)

// rotatingServer is a mail server whose token endpoint rotates refresh tokens and, like Stalwart,
// treats a reused refresh token as theft: it revokes the whole token family.
type rotatingServer struct {
	*httptest.Server
	mu        sync.Mutex
	refresh   string          // the only redeemable refresh token, "" once revoked
	access    map[string]bool // live access tokens
	redeemed  int
	reuseSeen bool
}

func newRotatingServer(t *testing.T) *rotatingServer {
	t.Helper()
	s := &rotatingServer{refresh: "rt0", access: map[string]bool{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			time.Sleep(50 * time.Millisecond) // both processes reach the server before either answer
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.URL.Path == "/token" {
			if rt := r.PostFormValue("refresh_token"); rt == "" || rt != s.refresh {
				s.reuseSeen = true
				s.refresh, s.access = "", map[string]bool{}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":"invalid_grant"}`)
				return
			}
			s.redeemed++
			at := fmt.Sprintf("at%d", s.redeemed)
			s.refresh = fmt.Sprintf("rt%d", s.redeemed)
			s.access[at] = true
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":%q}`, at, s.refresh)
			return
		}
		if !s.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"capabilities":{"urn:ietf:params:jmap:core":{},"urn:ietf:params:jmap:mail":{}},`+
			`"accounts":{"a":{"name":"x","isPersonal":true}},"primaryAccounts":{"urn:ietf:params:jmap:mail":"a"},`+
			`"username":"alice@example.test","apiUrl":"/jmap/","state":"s1"}`)
	}))
	t.Cleanup(s.Close)
	return s
}

// sharedDataDir stores one account whose access token has expired, as a previous sign-in left it.
func sharedDataDir(t *testing.T, srv *rotatingServer) string {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, 32)
	// A key file keeps the test away from the OS keyring.
	if err := os.WriteFile(filepath.Join(dir, "master.key"), []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if _, err := st.UpsertUser(ctx, "", store.LocalUser); err != nil {
		t.Fatal(err)
	}
	meta := &mailauth.Meta{}
	meta.Issuer, meta.TokenEndpoint = srv.URL, srv.URL+"/token"
	if err := st.SaveHost(ctx, srv.URL, hostKind, &store.Host{Meta: meta, Registration: &mailauth.Registration{ClientID: "c", AuthMethod: "none"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveAccount(ctx, &store.Account{UserID: store.LocalUser, Email: "alice@example.test", Issuer: srv.URL, SessionURL: srv.URL + "/jmap/session",
		Token: &oauth2.Token{AccessToken: "at0", RefreshToken: "rt0", Expiry: time.Now().Add(-time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func accountClient(t *testing.T, m *manager) *jmapc.Client {
	t.Helper()
	accts, err := m.Accounts(context.Background())
	if err != nil || len(accts) != 1 {
		t.Fatalf("Accounts = %v, %v", accts, err)
	}
	return accts[0].Client
}

// Each MCP client spawns its own stdio process over the same data directory. When the access token
// expires, only one of them may redeem the refresh token; the others must pick up the rotated token
// from the store instead of replaying the one they read at start, which would get the account revoked.
func TestStdioProcessesShareRotatedRefreshToken(t *testing.T) {
	srv := newRotatingServer(t)
	cfg := &config.Config{DataDir: sharedDataDir(t, srv), Net: netguard.Options{AllowPrivate: true, InsecureTLS: true}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var clients []*jmapc.Client
	for range 2 {
		m, err := newManager(cfg, log)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		clients = append(clients, accountClient(t, m))
	}
	var wg sync.WaitGroup
	for i, c := range clients {
		wg.Go(func() {
			if _, err := c.Session(context.Background()); err != nil {
				t.Errorf("process %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.reuseSeen || srv.redeemed != 1 {
		t.Fatalf("refresh token redeemed %d times, reuse detected: %v; want a single redemption", srv.redeemed, srv.reuseSeen)
	}
}
