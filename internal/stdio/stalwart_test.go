//go:build integration

package stdio

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/zalando/go-keyring"

	"github.com/kOlapsis/jmap-mcp/internal/config"
	"github.com/kOlapsis/jmap-mcp/internal/store"
	"github.com/kOlapsis/jmap-mcp/internal/testenv"
	"github.com/kOlapsis/jmap-mcp/internal/tools"
)

func TestStalwartLocalAccounts(t *testing.T) {
	keyring.MockInit()
	sw := testenv.Start(t)
	alice := sw.CreateUser(t, "alice", "alice-password-1")
	bob := sw.CreateUser(t, "bob", "bob-password-1")
	cfg := &config.Config{DataDir: t.TempDir(), Net: sw.Net()}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	m, err := newManager(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	browser := func(user, password string) func(string) error {
		return func(u string) error {
			redirect, err := sw.Authorize(u, user, password)
			if err != nil {
				return err
			}
			// The callback handler is served by browserFlow after this function returns.
			go func() {
				resp, err := http.Get(redirect)
				if err != nil {
					t.Error(err)
					return
				}
				resp.Body.Close()
			}()
			return nil
		}
	}
	m.browser = browser(alice, "alice-password-1")
	b := &backend{cfg: cfg, log: log, mgr: m}
	srv := tools.New(tools.Options{Backend: b, Connector: m, Mode: "stdio"})
	m.onChange = func() { srv.Sync(ctx) }
	ct, st := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			if strings.Contains(req.Params.Message, "Which one") {
				return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"choice": bob}}, nil
			}
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"email": alice}}, nil
		},
	}).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	// Browser flow, with the address asked by elicitation.
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "connect_account", Arguments: map[string]any{}})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "connected") {
		t.Fatalf("connect_account: %v %+v", err, res)
	}
	tl, _ := cs.ListTools(ctx, nil)
	if !hasTool(tl, "list_identities") || !hasTool(tl, "vacation_response") || !hasTool(tl, "sieve_scripts") {
		t.Fatalf("optional tools not registered after connecting: %d tools", len(tl.Tools))
	}

	m.browser = browser(bob, "bob-password-1")
	if _, err := m.Connect(ctx, bob, false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		accts, _ := m.Accounts(ctx)
		if len(accts) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("second browser flow did not complete: %d accounts", len(accts))
		}
		time.Sleep(time.Second)
	}

	// Two accounts and no default: the account is asked, then remembered.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_mailboxes", Arguments: map[string]any{}})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, bob) {
		t.Fatalf("list_mailboxes after choosing: %v %+v", err, res)
	}
	res, _ = cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_accounts", Arguments: map[string]any{}})
	if txt := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(txt, `{"email":"`+bob+`","default":true}`) {
		t.Fatalf("default not remembered: %s", txt)
	}
	m.Close()

	// Restart: accounts survive, and an expired token is refreshed and saved.
	m, err = newManager(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	rows, _ := m.st.Accounts(ctx, store.LocalUser)
	if len(rows) != 2 {
		t.Fatalf("accounts after restart: %d", len(rows))
	}
	old := rows[0].Token.AccessToken
	expired := *rows[0].Token
	expired.Expiry = time.Now().Add(-time.Hour)
	if err := m.st.UpdateToken(ctx, rows[0].ID, &expired); err != nil {
		t.Fatal(err)
	}
	accts, _ := m.Accounts(ctx)
	for _, a := range accts {
		a.Client.Invalidate()
		if _, err := a.Client.MailAccount(ctx); err != nil {
			t.Fatalf("%s after refresh: %v", a.Email, err)
		}
	}
	rows, _ = m.st.Accounts(ctx, store.LocalUser)
	if rows[0].Token.AccessToken == old || !rows[0].Token.Valid() {
		t.Fatal("refreshed token was not saved")
	}
}

func hasTool(l *mcp.ListToolsResult, name string) bool {
	for _, t := range l.Tools {
		if t.Name == name {
			return true
		}
	}
	return false
}

func TestStalwartDeviceFlow(t *testing.T) {
	keyring.MockInit()
	sw := testenv.Start(t)
	user := sw.CreateUser(t, "alice", "alice-password-1")
	const clientID = "jmap-mcp-device-test"
	sw.CreateDeviceClient(t, clientID, loopbackURI)
	cfg := &config.Config{DataDir: t.TempDir(), Net: sw.Net(), ClientID: clientID,
		Args: []string{"add", "https://" + testenv.Host + "/jmap/session"}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := t.Context()
	if _, err := AddClient(ctx, cfg, log); err != nil {
		t.Fatal(err)
	}
	m, err := newManager(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	msg, err := m.Connect(ctx, user, true)
	if err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`code ([A-Z0-9-]+)`).FindStringSubmatch(msg)
	if code == nil {
		t.Fatalf("no user code in %q", msg)
	}
	if err := sw.ApproveDevice(code[1], user, "alice-password-1"); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); {
		accts, _ := m.Accounts(ctx)
		if len(accts) == 1 && accts[0].Email == user {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatal("device flow did not complete")
}

func TestStalwartExternalIdP(t *testing.T) {
	keyring.MockInit()
	sw := testenv.Start(t)
	idp := testenv.StartIdP(t, "stalwart-webui", "alice@"+testenv.Domain)
	idp.Redirect = regexp.MustCompile(`^http://127[.]0[.]0[.]1:[0-9]+/callback$`)
	sw.UseIdP(t, idp, nil)
	cfg := &config.Config{DataDir: t.TempDir(), Net: sw.Net()}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	hc := cfg.Net.Client(10 * time.Second)
	req, _ := http.NewRequest(http.MethodGet, "https://"+testenv.Host+"/jmap/session", nil)
	req.Header.Set("Authorization", "Bearer "+idp.AccessToken("another-app"))
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token of another application: HTTP %d %s", resp.StatusCode, body)
	}

	m, err := newManager(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	m.browser = idpBrowser(t, idp)
	if _, err := m.Connect(ctx, idp.Email, false); err == nil || !strings.Contains(err.Error(), idp.Issuer+" does not support dynamic client registration") ||
		!strings.Contains(err.Error(), "jmap-mcp client add "+idp.Email) {
		t.Fatalf("expected the static client instructions, got %v", err)
	}
	cfg.Args, cfg.ClientID = []string{"add", idp.Email}, idp.ClientID
	if iss, err := AddClient(ctx, cfg, log); err != nil || iss != idp.Issuer {
		t.Fatalf("client add: %q %v", iss, err)
	}
	msg, err := m.Connect(ctx, idp.Email, false)
	if err != nil || !strings.Contains(msg, "connected") {
		t.Fatalf("connect with the static client: %q %v", msg, err)
	}
	if s := idp.Scopes(); len(s) != 1 || s[0] != testenv.IdPScopes {
		t.Fatalf("requested scopes %q", s)
	}
	m.Close()

	// Each refresh rotates the refresh token: the second one only works if the first rotation was saved.
	for i := 1; i <= 2; i++ {
		m, err := newManager(cfg, log)
		if err != nil {
			t.Fatal(err)
		}
		rows, _ := m.st.Accounts(ctx, store.LocalUser)
		if len(rows) != 1 {
			t.Fatalf("%d accounts", len(rows))
		}
		old := rows[0].Token.RefreshToken
		expired := *rows[0].Token
		expired.Expiry = time.Now().Add(-time.Hour)
		if err := m.st.UpdateToken(ctx, rows[0].ID, &expired); err != nil {
			t.Fatal(err)
		}
		accts, _ := m.Accounts(ctx)
		if _, err := accts[0].Client.MailAccount(ctx); err != nil {
			t.Fatalf("refresh %d: %v", i, err)
		}
		rows, _ = m.st.Accounts(ctx, store.LocalUser)
		if rows[0].Token.RefreshToken == old || idp.Refreshes() != i {
			t.Fatalf("refresh %d: rotated token not saved (%d refreshes, same token %v)", i, idp.Refreshes(), rows[0].Token.RefreshToken == old)
		}
		m.Close()
	}
}

// idpBrowser signs the user in at the test provider and follows its redirect to the local callback.
func idpBrowser(t *testing.T, idp *testenv.IdP) func(string) error {
	return func(u string) error {
		go func() {
			redirect, err := idp.Authorize(u)
			if err != nil {
				t.Error(err)
				return
			}
			resp, err := http.Get(redirect)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		}()
		return nil
	}
}

// The mail server names the account from preferred_username, which the provider releases only under
// the profile scope; the provider's email address is outside the mail domain, so it cannot stand in.
func TestStalwartExternalIdPPreferredUsername(t *testing.T) {
	keyring.MockInit()
	sw := testenv.Start(t)
	idp := testenv.StartIdP(t, "stalwart-webui", "alice@elsewhere.test")
	idp.Redirect = regexp.MustCompile(`^http://127[.]0[.]0[.]1:[0-9]+/callback$`)
	sw.UseIdP(t, idp, map[string]any{"claimUsername": "preferred_username", "usernameDomain": testenv.Domain})
	email := "alice@" + testenv.Domain
	cfg := &config.Config{DataDir: t.TempDir(), Net: sw.Net(), Args: []string{"add", email}, ClientID: idp.ClientID}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	if _, err := AddClient(ctx, cfg, log); err != nil {
		t.Fatal(err)
	}
	m, err := newManager(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.browser = idpBrowser(t, idp)
	msg, err := m.Connect(ctx, email, false)
	if err != nil || !strings.Contains(msg, "connected") {
		t.Fatalf("connect: %q %v (requested scopes %q)", msg, err, idp.Scopes())
	}
}
