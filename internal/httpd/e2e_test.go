package httpd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/kOlapsis/jmap-mcp/internal/config"
	"github.com/kOlapsis/jmap-mcp/internal/mailview"
	"github.com/kOlapsis/jmap-mcp/internal/netguard"
	"github.com/kOlapsis/jmap-mcp/internal/store"
	"github.com/kOlapsis/jmap-mcp/internal/tools"
)

const clientRedirect = "http://127.0.0.1:9999/cb"

// webClientRedirect is the redirect of a hosted client such as ChatGPT; the tests never fetch it.
const webClientRedirect = "https://assistant.example/oauth/callback"

type bridge struct {
	srv  *Server
	http *httptest.Server
	net  netguard.Options
	// public is where clients reach the bridge when a proxy sits in front of it; empty means http.URL.
	public string
}

// base is the URL clients use for the bridge's OAuth endpoints.
func (b *bridge) base() string {
	if b.public != "" {
		return b.public
	}
	return b.http.URL
}

func newBridge(t *testing.T, resolve map[string]string, stateless ...bool) *bridge {
	t.Helper()
	return newBridgeWith(t, resolve, func(cfg *config.Config) {
		if len(stateless) > 0 {
			cfg.Stateless = stateless[0]
		}
	})
}

// newBridgeWith starts a bridge whose configuration is adjusted by configure.
func newBridgeWith(t *testing.T, resolve map[string]string, configure func(*config.Config)) *bridge {
	t.Helper()
	n := testNet(resolve)
	cfg := &config.Config{DataDir: t.TempDir(), Net: n}
	configure(cfg)
	srv, err := New(cfg, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return &bridge{srv: srv, http: hs, net: n}
}

// newBridgeIn starts a bridge on the data directory dir, which may already hold a store.
func newBridgeIn(t *testing.T, dir string, resolve map[string]string) *bridge {
	t.Helper()
	return newBridgeWith(t, resolve, func(cfg *config.Config) { cfg.DataDir = dir })
}

func testNet(resolve map[string]string) netguard.Options {
	return netguard.Options{AllowPrivate: true, InsecureTLS: true, AllowHTTP: true, Resolve: resolve}
}

func mailResolve(m *fakeMail) map[string]string {
	u, _ := url.Parse(m.URL)
	return map[string]string{"example.com:443": u.Host}
}

var requestField = regexp.MustCompile(`name="request" value="([^"]+)"`)

// authorize plays the user's browser from an authorization URL of the bridge to the client redirect.
// login, when set, stands in for the mail server's own sign-in page and returns the URL it would redirect to.
func (b *bridge) authorize(authURL, email string) (url.Values, error) {
	return b.authorizeWith(authURL, email, nil)
}

func (b *bridge) authorizeWith(authURL, email string, login func(string) (string, error)) (url.Values, error) {
	jar, _ := cookiejar.New(nil)
	hc := b.net.Client(10 * time.Second)
	hc.Jar = jar
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Get(authURL)
	if err != nil {
		return nil, err
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "" {
		u, _ := url.Parse(loc)
		return u.Query(), nil
	}
	m := requestField.FindSubmatch(page)
	if m == nil {
		return nil, fmt.Errorf("no consent form (HTTP %d): %s", resp.StatusCode, page)
	}
	resp, err = hc.PostForm(b.base()+"/authorize", url.Values{"request": {string(m[1])}, "email": {email}, "action": {"allow"}})
	for hops := 0; err == nil && hops < 10; hops++ {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		loc := resp.Header.Get("Location")
		if strings.HasPrefix(loc, clientRedirect) || strings.HasPrefix(loc, webClientRedirect) {
			u, _ := url.Parse(loc)
			return u.Query(), nil
		}
		if loc == "" {
			return nil, fmt.Errorf("ended at HTTP %d: %s", resp.StatusCode, body)
		}
		if login != nil && !strings.HasPrefix(loc, b.base()) {
			if loc, err = login(loc); err != nil {
				return nil, err
			}
		}
		resp, err = hc.Get(loc)
	}
	return nil, fmt.Errorf("authorization did not complete: %w", err)
}

// sdkOAuth is the OAuth handler of an SDK client that registers itself and signs in as Alice.
func (b *bridge) sdkOAuth(t *testing.T, clientName string) *auth.AuthorizationCodeHandler {
	t.Helper()
	h, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		DynamicClientRegistrationConfig: &auth.DynamicClientRegistrationConfig{Metadata: &oauthex.ClientRegistrationMetadata{
			RedirectURIs: []string{clientRedirect}, ClientName: clientName, TokenEndpointAuthMethod: "none",
			GrantTypes: []string{"authorization_code", "refresh_token"},
		}},
		RedirectURL:         clientRedirect,
		RequestRefreshToken: true,
		AuthorizationCodeFetcher: func(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
			q, err := b.authorize(args.URL, "Alice@example.com")
			if err != nil {
				return nil, err
			}
			return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// sdkSession signs Alice in with the go-sdk OAuth client and opens an MCP session.
func sdkSession(t *testing.T, b *bridge) *mcp.ClientSession {
	t.Helper()
	h := b.sdkOAuth(t, "e2e client")
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "1"}, nil).Connect(context.Background(),
		&mcp.StreamableClientTransport{Endpoint: b.http.URL + "/mcp", OAuthHandler: h}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func TestEndToEndWithSDKClient(t *testing.T) {
	mail := newFakeMail(t)
	b := newBridge(t, mailResolve(mail))
	ctx := context.Background()
	cs := sdkSession(t, b)
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_mailboxes", Arguments: map[string]any{}})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, `"path":"Inbox"`) {
		t.Fatalf("list_mailboxes: %v %+v", err, res)
	}
	res, _ = cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_accounts", Arguments: map[string]any{}})
	if txt := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(txt, "alice@example.com") {
		t.Fatalf("list_accounts: %s", txt)
	}
	tl, _ := cs.ListTools(ctx, nil)
	for _, tool := range tl.Tools {
		if tool.Name == "connect_account" || tool.Name == "send_email" {
			t.Errorf("%s must not be exposed in HTTP mode with sending disabled", tool.Name)
		}
	}
}

func TestEndToEndWithStatelessSDKClient(t *testing.T) {
	mail := newFakeMail(t)
	b := newBridge(t, mailResolve(mail), true)
	ctx := context.Background()
	cs := sdkSession(t, b)

	tl, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list in stateless mode: %v", err)
	}
	foundMailboxTool := false
	for _, tool := range tl.Tools {
		if tool.Name == "list_mailboxes" {
			foundMailboxTool = true
		}
		if tool.Name == "connect_account" || tool.Name == "send_email" {
			t.Errorf("%s must not be exposed in HTTP mode with sending disabled", tool.Name)
		}
	}
	if !foundMailboxTool {
		t.Fatal("list_mailboxes not found in tools/list response")
	}

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_mailboxes", Arguments: map[string]any{}})
	if err != nil || res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, `"path":"Inbox"`) {
		t.Fatalf("list_mailboxes in stateless mode: %v %+v", err, res)
	}
}

func TestEndToEndReadOnly(t *testing.T) {
	mail := newFakeMail(t)
	b := newBridgeWith(t, mailResolve(mail), func(cfg *config.Config) { cfg.ReadOnly, cfg.EnableSend = true, true })
	cs := sdkSession(t, b)
	tl, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tl.Tools {
		if tool.Name == "update_emails" || tool.Name == "send_email" {
			t.Errorf("%s exposed in read-only HTTP mode", tool.Name)
		}
	}
	if !strings.Contains(cs.InitializeResult().Instructions, "read-only") {
		t.Errorf("instructions: %s", cs.InitializeResult().Instructions)
	}
}

// oauthClient is a hand-written client used to probe the authorization server.
type oauthClient struct {
	b        *bridge
	id       string
	verifier string
	redirect string // clientRedirect when empty
}

func (c *oauthClient) redirectURI() string {
	if c.redirect == "" {
		return clientRedirect
	}
	return c.redirect
}

func (c *oauthClient) authURL(extra url.Values) string {
	verifier, challenge := pkce()
	c.verifier = verifier
	q := url.Values{"response_type": {"code"}, "client_id": {c.id}, "redirect_uri": {c.redirectURI()}, "state": {"xyz"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "resource": {c.b.http.URL + "/mcp"}}
	for k, v := range extra {
		q[k] = v
	}
	return c.b.base() + "/authorize?" + q.Encode()
}

func (c *oauthClient) token(form url.Values) (int, map[string]any) {
	form.Set("client_id", c.id)
	resp, err := http.PostForm(c.b.base()+"/token", form)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func pkce() (string, string) {
	v := store.RandomToken("")
	return v, s256(v)
}

func (c *oauthClient) login(t *testing.T) map[string]any {
	t.Helper()
	q, err := c.b.authorize(c.authURL(nil), "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("state") != "xyz" || q.Get("iss") != c.b.base() || q.Get("code") == "" {
		t.Fatalf("authorization response: %v", q)
	}
	status, tok := c.token(url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {c.redirectURI()}, "code_verifier": {c.verifier}})
	if status != http.StatusOK {
		t.Fatalf("token: %d %v", status, tok)
	}
	return tok
}

func register(t *testing.T, b *bridge, body string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(b.base()+"/register", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func mcpStatus(t *testing.T, b *bridge, token string, header http.Header) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, b.http.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if h := header.Get("Host"); h != "" {
		req.Host = h
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("WWW-Authenticate")
}

func TestAuthorizationServer(t *testing.T) {
	mail := newFakeMail(t)
	b := newBridge(t, mailResolve(mail))

	status, www := mcpStatus(t, b, "", nil)
	if status != http.StatusUnauthorized || !strings.Contains(www, `resource_metadata="`+b.http.URL+`/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("unauthenticated MCP request: %d %q", status, www)
	}
	var prm oauthex.ProtectedResourceMetadata
	resp, _ := http.Get(b.http.URL + "/.well-known/oauth-protected-resource/mcp")
	_ = json.NewDecoder(resp.Body).Decode(&prm)
	resp.Body.Close()
	if prm.Resource != b.http.URL+"/mcp" || prm.AuthorizationServers[0] != b.http.URL {
		t.Fatalf("resource metadata: %+v", prm)
	}

	if status, _ := register(t, b, `{"redirect_uris":["http://evil.example/cb"]}`); status != http.StatusBadRequest {
		t.Fatalf("http redirect accepted: %d", status)
	}
	if status, _ := register(t, b, `{"redirect_uris":["https://ok.example/cb#frag"]}`); status != http.StatusBadRequest {
		t.Fatalf("fragment accepted: %d", status)
	}
	status, reg := register(t, b, `{"redirect_uris":["`+clientRedirect+`"],"token_endpoint_auth_method":"none","client_name":"probe"}`)
	if status != http.StatusCreated || reg["client_secret"] != nil {
		t.Fatalf("registration: %d %v", status, reg)
	}
	c := &oauthClient{b: b, id: reg["client_id"].(string)}

	resp, _ = http.Get(c.authURL(url.Values{"redirect_uri": {"http://127.0.0.1:9999/other"}}))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unregistered redirect: %d", resp.StatusCode)
	}
	q, _ := b.authorize(c.authURL(url.Values{"code_challenge_method": {"plain"}}), "alice@example.com")
	if q.Get("error") != "invalid_request" {
		t.Fatalf("plain PKCE: %v", q)
	}
	q, _ = b.authorize(c.authURL(url.Values{"resource": {"https://other.example/mcp"}}), "alice@example.com")
	if q.Get("error") != "invalid_target" {
		t.Fatalf("foreign resource: %v", q)
	}

	q, err := b.authorize(c.authURL(nil), "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if status, tok := c.token(url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {clientRedirect}, "code_verifier": {strings.Repeat("w", 43)}}); status != http.StatusBadRequest || tok["error"] != "invalid_grant" {
		t.Fatalf("bad verifier: %d %v", status, tok)
	}
	if status, _ := c.token(url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {clientRedirect}, "code_verifier": {c.verifier}}); status != http.StatusBadRequest {
		t.Fatal("a code must work only once")
	}

	q, err = b.authorize(c.authURL(nil), "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {clientRedirect}, "code_verifier": {c.verifier}}
	_, first := c.token(form)
	if status, _ := c.token(form); status != http.StatusBadRequest {
		t.Fatal("a replayed code must be refused")
	}
	if status, _ := mcpStatus(t, b, first["access_token"].(string), nil); status != http.StatusUnauthorized {
		t.Fatal("tokens issued from a replayed code must be revoked")
	}

	tok := c.login(t)
	access := tok["access_token"].(string)
	if status, _ := mcpStatus(t, b, access, nil); status != http.StatusOK {
		t.Fatalf("authorized MCP request: %d", status)
	}
	if status, _ := mcpStatus(t, b, access, http.Header{"X-Forwarded-Host": {"other.example"}}); status != http.StatusUnauthorized {
		t.Fatalf("token accepted for another resource: %d", status)
	}
	if status, _ := mcpStatus(t, b, "jmcp_at_forged", nil); status != http.StatusUnauthorized {
		t.Fatalf("forged token accepted: %d", status)
	}
	b.srv.cfg.PublicURL = b.http.URL
	if status, _ := mcpStatus(t, b, access, http.Header{"Host": {"mcp.example.com"}}); status != http.StatusOK {
		t.Fatalf("request from a local reverse proxy with a public Host: %d", status)
	}
	b.srv.cfg.PublicURL = ""

	status, rotated := c.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}})
	if status != http.StatusOK || rotated["refresh_token"] == tok["refresh_token"] {
		t.Fatalf("refresh: %d %v", status, rotated)
	}
	_, other := register(t, b, `{"redirect_uris":["`+clientRedirect+`"],"token_endpoint_auth_method":"none"}`)
	thief := &oauthClient{b: b, id: other["client_id"].(string)}
	if status, _ := thief.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rotated["refresh_token"].(string)}}); status != http.StatusBadRequest {
		t.Fatal("a refresh token must only work for its client")
	}
	if status, _ := c.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}); status != http.StatusBadRequest {
		t.Fatal("a rotated refresh token must not work again")
	}
	if status, _ := c.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rotated["refresh_token"].(string)}}); status != http.StatusBadRequest {
		t.Fatal("reusing a rotated refresh token must revoke the whole family")
	}
	if status, _ := mcpStatus(t, b, rotated["access_token"].(string), nil); status != http.StatusUnauthorized {
		t.Fatal("access tokens of a revoked family must stop working")
	}
}

func TestClientIDMetadataDocument(t *testing.T) {
	mail := newFakeMail(t)
	const id = "https://client.example/oauth/metadata.json"
	doc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": id, "client_name": "Metadata Client", "redirect_uris": []string{clientRedirect}, "token_endpoint_auth_method": "none"})
	}))
	defer doc.Close()
	resolve := mailResolve(mail)
	du, _ := url.Parse(doc.URL)
	resolve["client.example:443"] = du.Host
	b := newBridge(t, resolve)
	c := &oauthClient{b: b, id: id}
	resp, err := http.Get(c.authURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), "Metadata Client") || !strings.Contains(string(page), "127.0.0.1:9999") {
		t.Fatalf("consent page: %s", page)
	}
	if tok := c.login(t); tok["access_token"] == nil {
		t.Fatal("no token for a CIMD client")
	}
}

func TestConsentPageWordingFollowsReadOnly(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		b := newBridgeWith(t, nil, func(cfg *config.Config) { cfg.ReadOnly = readOnly })
		_, reg := register(t, b, `{"redirect_uris":["`+clientRedirect+`"],"token_endpoint_auth_method":"none","client_name":"probe"}`)
		c := &oauthClient{b: b, id: reg["client_id"].(string)}
		resp, err := http.Get(c.authURL(nil))
		if err != nil {
			t.Fatal(err)
		}
		page, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if organizes := strings.Contains(string(page), "organize"); organizes == readOnly || !strings.Contains(string(page), "read") {
			t.Errorf("read-only %v: consent page %s", readOnly, page)
		}
	}
}

// TestClientIDMetadataDocumentAuthMethods covers documents that prefer another token endpoint authentication
// method, as ChatGPT's https://chatgpt.com/oauth/client.json does (MCP SEP-3149): they are served as public
// clients when they also list "none".
func TestClientIDMetadataDocumentAuthMethods(t *testing.T) {
	const id = "https://client.example/oauth/client.json"
	chatgpt := func(redirect string) map[string]any {
		return map[string]any{
			"client_id": id, "client_name": "ChatGPT", "redirect_uris": []string{redirect},
			"token_endpoint_auth_method":            "private_key_jwt",
			"token_endpoint_auth_methods_supported": []string{"none", "private_key_jwt"},
			"grant_types":                           []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"},
			"response_types":                        []string{"code"}, "token_endpoint_auth_signing_alg": "RS256",
			"jwks_uri": "https://client.example/oauth/jwks.json",
		}
	}
	keyOnly := chatgpt(webClientRedirect)
	delete(keyOnly, "token_endpoint_auth_methods_supported")
	noPublic := chatgpt(webClientRedirect)
	noPublic["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
	cases := []struct {
		name     string
		doc      map[string]any
		redirect string
		accepted bool
	}{
		{"prefers a key, accepts none", chatgpt(webClientRedirect), webClientRedirect, true},
		{"prefers a key, accepts none, loopback redirect", chatgpt(clientRedirect), clientRedirect, false},
		{"key only, no list", keyOnly, webClientRedirect, false},
		{"list without none", noPublic, webClientRedirect, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mail := newFakeMail(t)
			doc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(tc.doc)
			}))
			defer doc.Close()
			resolve := mailResolve(mail)
			du, _ := url.Parse(doc.URL)
			resolve["client.example:443"] = du.Host
			b := newBridge(t, resolve)
			c := &oauthClient{b: b, id: id, redirect: tc.redirect}
			if !tc.accepted {
				resp, err := http.Get(c.authURL(nil))
				if err != nil {
					t.Fatal(err)
				}
				page, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(page), "Unknown application") {
					t.Fatalf("document must be refused, got HTTP %d: %s", resp.StatusCode, page)
				}
				return
			}
			tok := c.login(t)
			if tok["access_token"] == nil {
				t.Fatal("no token for a client preferring key authentication but accepting none")
			}
			if status, _ := c.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}); status != http.StatusOK {
				t.Fatalf("refresh without client authentication: HTTP %d", status)
			}
		})
	}
}

func TestSignedAttachmentLinks(t *testing.T) {
	mail := newFakeMail(t)
	b := newBridge(t, mailResolve(mail))
	reg := func() string {
		_, r := register(t, b, `{"redirect_uris":["`+clientRedirect+`"],"token_endpoint_auth_method":"none"}`)
		return r["client_id"].(string)
	}
	(&oauthClient{b: b, id: reg()}).login(t)
	ctx := context.Background()
	userID, _ := b.srv.st.UpsertUser(ctx, mailIssuer, "alice@example.com")
	ub := &userBackend{s: b.srv, user: userID}
	accts, err := ub.Accounts(ctx)
	if err != nil || len(accts) != 1 {
		t.Fatalf("accounts: %v %d", err, len(accts))
	}
	req := &mcp.CallToolRequest{Extra: &mcp.RequestExtra{Header: http.Header{http.CanonicalHeaderKey(baseHeader): {b.http.URL}}}}
	link, err := ub.AttachmentLink(ctx, req, accts[0], "A", mailview.Attachment{ID: "blob1", Name: "rapport été.pdf", Type: "application/pdf"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "%PDF-1.7 fake" || resp.Header.Get("Content-Type") != "application/octet-stream" ||
		!strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment;") {
		t.Fatalf("download: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	other := &userBackend{s: b.srv, user: "someone-else"}
	forged, _ := other.AttachmentLink(ctx, req, &tools.Account{Email: "alice@example.com"}, "A", mailview.Attachment{ID: "blob1"})
	for _, bad := range []string{link[:len(link)-2] + "xx", forged} {
		resp, _ := http.Get(bad)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("link %s: HTTP %d", bad, resp.StatusCode)
		}
	}
}

func TestBaseFromHeaders(t *testing.T) {
	for _, c := range []struct {
		h    http.Header
		host string
		want string
	}{
		{http.Header{}, "bridge:8080", "http://bridge:8080"},
		{http.Header{"X-Forwarded-Proto": {"https"}, "X-Forwarded-Host": {"mcp.example.com"}}, "bridge:8080", "https://mcp.example.com"},
		{http.Header{"X-Forwarded-Proto": {"https, http"}, "X-Forwarded-Host": {"mcp.example.com"}, "X-Forwarded-Prefix": {"/mail/"}}, "b", "https://mcp.example.com/mail"},
		{http.Header{"X-Forwarded-Host": {`evil"><script>`}}, "bridge", "http://bridge"},
	} {
		if got := baseFromHeaders(c.h, c.host, false); got != c.want {
			t.Errorf("baseFromHeaders(%v) = %s, want %s", c.h, got, c.want)
		}
	}
}

func TestStaticClientFallback(t *testing.T) {
	mail := newFakeMail(t)
	mail.closedReg = true
	b := newBridge(t, mailResolve(mail))
	_, reg := register(t, b, `{"redirect_uris":["`+clientRedirect+`"],"token_endpoint_auth_method":"none"}`)
	c := &oauthClient{b: b, id: reg["client_id"].(string)}
	if _, err := b.authorize(c.authURL(nil), "alice@example.com"); err == nil || !strings.Contains(err.Error(), b.http.URL+"/callback") {
		t.Fatalf("expected the operator instructions with the redirect address, got %v", err)
	}

	admin := func(token string, form url.Values, header http.Header) int {
		req, _ := http.NewRequest(http.MethodPost, b.http.URL+"/admin", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range header {
			req.Header[k] = v
		}
		if token != "" {
			req.SetBasicAuth("admin", token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	form := url.Values{"server": {"alice@example.com"}, "client_id": {"static-client"}, "client_secret": {"static-secret"}, "auth_method": {"client_secret_basic"}}
	if status := admin("", form, nil); status != http.StatusUnauthorized {
		t.Fatalf("admin without token: %d", status)
	}
	if status := admin("wrong", form, nil); status != http.StatusUnauthorized {
		t.Fatalf("admin with a wrong token: %d", status)
	}
	if status := admin(b.srv.AdminToken(), form, http.Header{"Sec-Fetch-Site": {"cross-site"}}); status != http.StatusForbidden {
		t.Fatalf("cross-site admin post: %d", status)
	}
	if status := admin(b.srv.AdminToken(), form, nil); status != http.StatusOK {
		t.Fatalf("admin save: %d", status)
	}
	if tok := c.login(t); tok["access_token"] == nil {
		t.Fatal("no token with the static client")
	}
}

func TestRateLimitKey(t *testing.T) {
	for _, c := range []struct{ remote, xff, want string }{
		{"203.0.113.9:1234", "", "203.0.113.9"},
		{"8.8.8.8:1234", "1.2.3.4", "8.8.8.8"},
		{"172.18.0.2:1234", "1.2.3.4, 9.9.9.9", "9.9.9.9"},
		{"127.0.0.1:1234", "", "127.0.0.1"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got, _ := clientIP(r); got != c.want {
			t.Errorf("clientIP(%s, %q) = %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}

func TestStatelessHTTPMultiRoundTrip(t *testing.T) {
	ctx := context.Background()

	srv := mcp.NewServer(
		&mcp.Implementation{Name: "stateless-mrtr-test", Version: "1"},
		nil,
	)
	mcp.AddTool(srv, &mcp.Tool{Name: "confirm"}, func(
		ctx context.Context,
		req *mcp.CallToolRequest,
		_ struct{},
	) (*mcp.CallToolResult, any, error) {
		if len(req.Params.InputResponses) == 0 {
			return &mcp.CallToolResult{
				InputRequests: mcp.InputRequestMap{
					"confirm": &mcp.ElicitParams{
						Mode:    "form",
						Message: "Continue?",
					},
				},
				RequestState: "state-1",
			}, nil, nil
		}

		if _, ok := req.Params.InputResponses["confirm"].(*mcp.ElicitResult); !ok {
			return nil, nil, fmt.Errorf("missing elicitation response")
		}

		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: "retried successfully"},
			},
		}, nil, nil
	})

	handler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true},
	)
	httpServer := httptest.NewServer(handler)
	defer httpServer.Close()

	elicitationCalled := false
	client := mcp.NewClient(
		&mcp.Implementation{Name: "stateless-mrtr-client", Version: "1"},
		&mcp.ClientOptions{
			ElicitationHandler: func(
				_ context.Context,
				_ *mcp.ElicitRequest,
			) (*mcp.ElicitResult, error) {
				elicitationCalled = true
				return &mcp.ElicitResult{Action: "accept"}, nil
			},
		},
	)

	cs, err := client.Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: httpServer.URL},
		nil,
	)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer cs.Close()

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "confirm"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !elicitationCalled {
		t.Fatal("elicitation handler was not called")
	}
	if res.NeedsInput() {
		t.Fatal("CallTool still needs input after automatic retry")
	}
	if len(res.Content) == 0 || res.Content[0].(*mcp.TextContent).Text != "retried successfully" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

// The resource comes from the sign-in, not from a static client's stored metadata or a concurrent sign-in.
func TestMailResourceFollowsTheSignIn(t *testing.T) {
	mail := newFakeMail(t)
	mail.closedReg = true
	b := newBridge(t, mailResolve(mail))
	form := url.Values{"server": {"alice@example.com"}, "client_id": {"static-client"}, "client_secret": {"static-secret"}, "auth_method": {"client_secret_basic"}}
	req, _ := http.NewRequest(http.MethodPost, b.http.URL+"/admin", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("admin", b.srv.AdminToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("admin save: %v %v", resp, err)
	}
	resp.Body.Close()

	mail.resource = mailIssuer
	_, reg := register(t, b, `{"redirect_uris":["`+clientRedirect+`"],"token_endpoint_auth_method":"none"}`)
	first := &oauthClient{b: b, id: reg["client_id"].(string)}
	second := &oauthClient{b: b, id: reg["client_id"].(string)}
	mailHC := b.net.Client(10 * time.Second)
	mailHC.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	q, err := b.authorizeWith(first.authURL(nil), "alice@example.com", func(loc string) (string, error) {
		// Another sign-in runs while the user is on the mail server's page, after the host dropped its resource.
		mail.mu.Lock()
		mail.resource = ""
		mail.mu.Unlock()
		second.login(t)
		resp, err := mailHC.Get(loc)
		if err != nil {
			return "", err
		}
		resp.Body.Close()
		return resp.Header.Get("Location"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if status, tok := first.token(url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {clientRedirect}, "code_verifier": {first.verifier}}); status != http.StatusOK {
		t.Fatalf("token: %d %v", status, tok)
	}
	mail.mu.Lock()
	defer mail.mu.Unlock()
	// The second sign-in reaches the mail server first; each token request repeats its own authorization's resource.
	want := []string{"", mailIssuer}
	if !slices.Equal(mail.authResources, want) || !slices.Equal(mail.tokenResources, want) {
		t.Fatalf("resources sent: authorization %q, token %q", mail.authResources, mail.tokenResources)
	}
}

func TestDisplayName(t *testing.T) {
	for _, tc := range []struct{ name, display, resource, title string }{
		{"default", "", "JMAP mail (jmap-mcp)", "JMAP mail"},
		{"configured", "Mail archive", "Mail archive", "Mail archive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBridge(t, mailResolve(newFakeMail(t)))
			b.srv.cfg.Name = tc.display
			resp, err := http.Get(b.http.URL + "/.well-known/oauth-protected-resource/mcp")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var prm oauthex.ProtectedResourceMetadata
			if err := json.NewDecoder(resp.Body).Decode(&prm); err != nil {
				t.Fatal(err)
			}
			if prm.ResourceName != tc.resource {
				t.Errorf("resource_name = %q, want %q", prm.ResourceName, tc.resource)
			}
			if got := sdkSession(t, b).InitializeResult().ServerInfo.Title; got != tc.title {
				t.Errorf("server info title = %q, want %q", got, tc.title)
			}
		})
	}
}

// pathMountedBridge is a bridge behind a proxy that serves the MCP endpoint at the public URL itself.
func pathMountedBridge(t *testing.T, resolve map[string]string) *bridge {
	t.Helper()
	return newBridgeWith(t, resolve, func(cfg *config.Config) {
		cfg.PublicURL = "https://h.example/mcp"
		cfg.ResourceURL = "https://h.example/mcp"
	})
}

func getJSON(t *testing.T, b *bridge, path string) map[string]any {
	t.Helper()
	resp, err := http.Get(b.http.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", path, resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestResourceURLMetadata(t *testing.T) {
	b := pathMountedBridge(t, nil)

	prm := getJSON(t, b, "/.well-known/oauth-protected-resource/mcp")
	if prm["resource"] != "https://h.example/mcp" || fmt.Sprint(prm["authorization_servers"]) != "[https://h.example/mcp]" {
		t.Fatalf("resource metadata: %v", prm)
	}
	as := getJSON(t, b, "/.well-known/oauth-authorization-server/mcp")
	if as["issuer"] != "https://h.example/mcp" || as["authorization_endpoint"] != "https://h.example/mcp/authorize" {
		t.Fatalf("authorization server metadata: %v", as)
	}
}

func TestResourceURLChallenge(t *testing.T) {
	b := pathMountedBridge(t, nil)

	status, www := mcpStatus(t, b, "", nil)
	if status != http.StatusUnauthorized || !strings.Contains(www, `resource_metadata="https://h.example/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("unauthenticated MCP request: %d %q", status, www)
	}
}

func TestResourceURLDerivedRoutes(t *testing.T) {
	b := newBridgeWith(t, nil, func(cfg *config.Config) {
		cfg.PublicURL = "https://h.example/auth"
		cfg.ResourceURL = "https://h.example/api/mcp"
	})

	if prm := getJSON(t, b, "/.well-known/oauth-protected-resource/api/mcp"); prm["resource"] != "https://h.example/api/mcp" {
		t.Fatalf("resource metadata: %v", prm)
	}
	if as := getJSON(t, b, "/.well-known/oauth-authorization-server/auth"); as["issuer"] != "https://h.example/auth" {
		t.Fatalf("authorization server metadata: %v", as)
	}
	_, www := mcpStatus(t, b, "", nil)
	if !strings.Contains(www, `resource_metadata="https://h.example/.well-known/oauth-protected-resource/api/mcp"`) {
		t.Fatalf("challenge: %q", www)
	}
}

func TestResourceURLTokens(t *testing.T) {
	b := pathMountedBridge(t, nil)
	_, reg := register(t, b, `{"redirect_uris":["`+clientRedirect+`"],"token_endpoint_auth_method":"none"}`)
	user, err := b.srv.st.UpsertUser(context.Background(), "https://idp.example", "alice")
	if err != nil {
		t.Fatal(err)
	}
	issue := func(resource string) string {
		token := store.RandomToken("")
		g := &store.Grant{UserID: user, ClientID: reg["client_id"].(string), Resource: resource, Scope: mcpScope}
		if err := b.srv.st.SaveToken(context.Background(), token, store.AccessToken, g, time.Hour); err != nil {
			t.Fatal(err)
		}
		return token
	}

	if status, www := mcpStatus(t, b, issue("https://h.example/mcp"), nil); status != http.StatusOK {
		t.Fatalf("token for the configured resource: %d %q", status, www)
	}
	if status, _ := mcpStatus(t, b, issue("https://h.example/mcp/mcp"), nil); status != http.StatusUnauthorized {
		t.Fatalf("token for the derived resource: %d", status)
	}
}

func TestResourceURLAuthorizeTarget(t *testing.T) {
	b := pathMountedBridge(t, nil)
	_, reg := register(t, b, `{"redirect_uris":["`+clientRedirect+`"],"token_endpoint_auth_method":"none"}`)
	c := &oauthClient{b: b, id: reg["client_id"].(string)}

	q, err := b.authorize(c.authURL(url.Values{"resource": {"https://h.example/mcp/mcp"}}), "alice@example.com")
	if err != nil || q.Get("error") != "invalid_target" {
		t.Fatalf("derived resource: %v %v", q, err)
	}
}

// proxiedBridge puts the README's prefix-stripping proxy for a bridge mounted at /mcp in front of a new bridge.
func proxiedBridge(t *testing.T, resolve map[string]string) (b *bridge, proxyURL string) {
	t.Helper()
	var bridgeURL *url.URL
	proxy := httptest.NewServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(bridgeURL)
		if strings.HasPrefix(r.In.URL.Path, "/mcp/") {
			r.Out.URL.Path = strings.TrimPrefix(r.In.URL.Path, "/mcp")
			r.Out.URL.RawPath = ""
		}
	}})
	t.Cleanup(proxy.Close)
	b = newBridgeWith(t, resolve, func(cfg *config.Config) {
		cfg.PublicURL = proxy.URL + "/mcp"
		cfg.ResourceURL = proxy.URL + "/mcp"
	})
	b.public = proxy.URL + "/mcp"
	bridgeURL, _ = url.Parse(b.http.URL)
	return b, proxy.URL
}

func TestResourceURLBehindPrefixProxy(t *testing.T) {
	mail := newFakeMail(t)
	b, proxyURL := proxiedBridge(t, mailResolve(mail))
	ctx := context.Background()

	cs, err := mcp.NewClient(&mcp.Implementation{Name: "proxied", Version: "1"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: proxyURL + "/mcp", OAuthHandler: b.sdkOAuth(t, "proxied client")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_mailboxes", Arguments: map[string]any{}})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, `"path":"Inbox"`) {
		t.Fatalf("list_mailboxes through the proxy: %v %+v", err, res)
	}

	_, reg := register(t, b, `{"redirect_uris":["`+clientRedirect+`"],"token_endpoint_auth_method":"none"}`)
	c := &oauthClient{b: b, id: reg["client_id"].(string)}
	q, err := b.authorize(c.authURL(url.Values{"resource": {proxyURL + "/mcp"}}), "alice@example.com")
	if err != nil || q.Get("code") == "" {
		t.Fatalf("authorize: %v %v", q, err)
	}
	status, tok := c.token(url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {clientRedirect},
		"code_verifier": {c.verifier}, "resource": {proxyURL + "/mcp/mcp"}})
	if status != http.StatusBadRequest || tok["error"] != "invalid_target" {
		t.Fatalf("token with another resource: %d %v", status, tok)
	}
}

// Without --resource-url the challenge keeps its form <base>/.well-known/oauth-protected-resource/mcp,
// which a prefix-stripping proxy forwards to the bridge's own metadata route.
func TestDefaultChallenge(t *testing.T) {
	const want = "https://h.example/mail/.well-known/oauth-protected-resource/mcp"
	for _, tc := range []struct {
		name, public string
		header       http.Header
	}{
		{"public URL", "https://h.example/mail", nil},
		{"forwarded headers", "", http.Header{"X-Forwarded-Proto": {"https"}, "X-Forwarded-Host": {"h.example"}, "X-Forwarded-Prefix": {"/mail"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBridgeWith(t, nil, func(cfg *config.Config) { cfg.PublicURL = tc.public })
			if _, www := mcpStatus(t, b, "", tc.header); !strings.Contains(www, `resource_metadata="`+want+`"`) {
				t.Fatalf("challenge = %q, want %s", www, want)
			}
			if tc.public == "" {
				return
			}
			if prm := getJSON(t, b, "/.well-known/oauth-protected-resource/mcp"); prm["resource"] != "https://h.example/mail/mcp" {
				t.Fatalf("metadata at the proxied challenge path: %v", prm)
			}
			resp, err := http.Get(b.http.URL + "/.well-known/oauth-protected-resource/mail/mcp")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("path-inserted route without --resource-url: %d", resp.StatusCode)
			}
		})
	}
}

// addClientConfig returns the configuration of `client add --http alice@example.com` against the data directory dir.
func addClientConfig(dir string, resolve map[string]string, publicURL string) *config.Config {
	return &config.Config{DataDir: dir, Net: testNet(resolve), PublicURL: publicURL, Args: []string{"add", "alice@example.com"},
		ClientID: "static-client", ClientSecret: "static-secret", ClientAuth: "client_secret_basic"}
}

func TestAddClientHTTPMatchesAdminPage(t *testing.T) {
	mail := newFakeMail(t)
	b := newBridge(t, mailResolve(mail))
	b.srv.cfg.PublicURL = b.http.URL
	ctx := context.Background()

	form := url.Values{"server": {"alice@example.com"}, "client_id": {"static-client"}, "client_secret": {"static-secret"}, "auth_method": {"client_secret_basic"}}
	req, _ := http.NewRequest(http.MethodPost, b.http.URL+"/admin", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("admin", b.srv.AdminToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin save: %d", resp.StatusCode)
	}
	fromPage, err := b.srv.st.Host(ctx, mailIssuer, hostKind)
	if err != nil {
		t.Fatal(err)
	}

	// A fresh data directory, so that only AddClient can have stored what is compared.
	dir := t.TempDir()
	issuer, err := AddClient(ctx, addClientConfig(dir, mailResolve(mail), b.http.URL+"/"))
	if err != nil || issuer != mailIssuer {
		t.Fatalf("AddClient = %q, %v", issuer, err)
	}
	fromCLI := storedHost(t, dir)
	if !reflect.DeepEqual(fromCLI, fromPage) {
		t.Fatalf("stored host differs:\ncli  %+v\npage %+v", fromCLI.Registration, fromPage.Registration)
	}
	if got := fromCLI.Registration.RedirectURIs; !reflect.DeepEqual(got, []string{b.http.URL + "/callback"}) {
		t.Fatalf("redirect URIs: %v", got)
	}
}

// storedHost returns the static client that AddClient stored in the data directory dir.
func storedHost(t *testing.T, dir string) *store.Host {
	t.Helper()
	srv, err := New(&config.Config{DataDir: dir}, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h, err := srv.st.Host(context.Background(), mailIssuer, hostKind)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestAddClientHTTPThenSignIn(t *testing.T) {
	mail := newFakeMail(t)
	mail.closedReg = true
	// The client is declared on an empty data directory, before any bridge runs on it.
	dir := t.TempDir()
	if _, err := AddClient(context.Background(), addClientConfig(dir, mailResolve(mail), "https://bridge.example.com")); err != nil {
		t.Fatal(err)
	}
	b := newBridgeIn(t, dir, mailResolve(mail))
	_, reg := register(t, b, `{"redirect_uris":["`+clientRedirect+`"],"token_endpoint_auth_method":"none"}`)
	c := &oauthClient{b: b, id: reg["client_id"].(string)}
	if tok := c.login(t); tok["access_token"] == nil {
		t.Fatal("no token with the declared client")
	}
}

func TestAddClientHTTPPublicURL(t *testing.T) {
	mail := newFakeMail(t)
	b := newBridge(t, mailResolve(mail))
	add := func(publicURL string) error {
		cfg := addClientConfig(b.srv.cfg.DataDir, mailResolve(mail), publicURL)
		cfg.Net.AllowHTTP = false // the bridge helper allows it, a deployment does not
		_, err := AddClient(context.Background(), cfg)
		return err
	}
	for name, publicURL := range map[string]string{
		"missing":     "",
		"blank":       "  \t ",
		"no scheme":   "mcp.example.com",
		"plain http":  "http://mcp.example.com",
		"query":       "https://mcp.example.com?a=b",
		"bare query":  "https://mcp.example.com/?",
		"fragment":    "https://mcp.example.com/#top",
		"bare #":      "https://mcp.example.com#",
		"credentials": "https://user:pass@mcp.example.com",
	} {
		t.Run(name, func(t *testing.T) {
			if err := add(publicURL); err == nil || !strings.Contains(err.Error(), "--public-url") {
				t.Fatalf("expected an error naming --public-url, got %v", err)
			}
			if hosts, _ := b.srv.st.StaticHosts(context.Background(), hostKind); len(hosts) != 0 {
				t.Fatalf("hosts stored: %v", hosts)
			}
		})
	}

	t.Run("trailing slash", func(t *testing.T) {
		if err := add(" https://mcp.example.com/base/ "); err != nil {
			t.Fatal(err)
		}
		h, err := b.srv.st.Host(context.Background(), mailIssuer, hostKind)
		if err != nil {
			t.Fatal(err)
		}
		if got := h.Registration.RedirectURIs; !slices.Equal(got, []string{"https://mcp.example.com/base/callback"}) {
			t.Fatalf("redirect URIs: %v", got)
		}
	})
}
