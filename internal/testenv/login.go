package testenv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/oauth2"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
	"github.com/kOlapsis/jmap-mcp/internal/mailauth"
)

// Login runs the real OAuth flow (discovery, public registration, PKCE) for a user and returns a JMAP client.
func (s *Stalwart) Login(t testing.TB, email, password string) *jmapc.Client {
	t.Helper()
	ctx := context.Background()
	env := mailauth.NewEnv(s.Net(), nil)
	srv, err := env.Discover(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := env.Register(ctx, srv.Meta, "jmap-mcp test", []string{"http://127.0.0.1/callback"}, false, srv.ResourceScopes...)
	if err != nil {
		t.Fatal(err)
	}
	cfg := mailauth.AuthConfig(srv.Meta, reg, "http://127.0.0.1:9/callback", srv.ResourceScopes)
	verifier := oauth2.GenerateVerifier()
	redirect, err := s.Authorize(cfg.AuthCodeURL("st", append(mailauth.ResourceOptions(srv.Resource), oauth2.S256ChallengeOption(verifier))...), email, password)
	if err != nil {
		t.Fatal(err)
	}
	ru, _ := url.Parse(redirect)
	tok, err := cfg.Exchange(env.Context(ctx), ru.Query().Get("code"), append(mailauth.ResourceOptions(srv.Resource), oauth2.VerifierOption(verifier))...)
	if err != nil {
		t.Fatal(err)
	}
	c := env.Client(cfg, tok, srv.SessionURL, nil)
	if dir := os.Getenv("JMAP_MCP_RECORD"); dir != "" {
		c.HTTP.Transport = &recorder{base: c.HTTP.Transport, dir: dir}
	}
	return c
}

// recorder dumps JMAP exchanges to numbered files, to refresh the unit test fixtures.
type recorder struct {
	base   http.RoundTripper
	dir    string
	mu     sync.Mutex
	n      int
	states map[string]string // the placeholder written for each state token
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	var reqBody []byte
	if req.Body != nil {
		reqBody, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(reqBody))
	}
	resp, err := r.base.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body = io.NopCloser(bytes.NewReader(respBody))
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n++
	ex := Exchange{Method: req.Method, Path: req.URL.Path, Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type")}
	if json.Valid(reqBody) {
		ex.Request = r.stableRequest(reqBody)
	} else if len(reqBody) > 0 {
		ex.RequestBody = reqBody
	}
	if strings.Contains(ex.ContentType, "json") && json.Valid(respBody) {
		ex.Response = r.stable(respBody)
	} else {
		ex.Body = respBody
	}
	out, _ := json.MarshalIndent(ex, "", "  ")
	_ = os.WriteFile(filepath.Join(r.dir, fmt.Sprintf("%03d.json", r.n)), out, 0o644)
	return resp, nil
}

// stableRequest keeps write preconditions tied to the state returned by the preceding read.
func (r *recorder) stableRequest(body []byte) json.RawMessage {
	var v map[string]json.RawMessage
	var using []string
	if json.Unmarshal(body, &v) != nil || json.Unmarshal(v["using"], &using) != nil {
		return body
	}
	slices.Sort(using)
	v["using"], _ = json.Marshal(using)
	if bytes.Contains(v["methodCalls"], []byte(`"ifInState"`)) {
		var calls [][]any
		d := json.NewDecoder(bytes.NewReader(v["methodCalls"]))
		d.UseNumber()
		if d.Decode(&calls) != nil {
			return body
		}
		for _, call := range calls {
			if len(call) == 3 {
				args, _ := call[1].(map[string]any)
				r.placeholders(args, "ifInState")
			}
		}
		v["methodCalls"], _ = json.Marshal(calls)
	}
	out, err := json.Marshal(v)
	if err != nil {
		return body
	}
	return out
}

// stable rewrites what differs between two recordings of the same exchanges: each state token becomes a numbered
// placeholder, the same for equal tokens, and the lists of */get responses are sorted by id.
func (r *recorder) stable(body []byte) json.RawMessage {
	var v map[string]any
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return body
	}
	r.placeholders(v, "state", "sessionState") // the session resource's state and every API response's sessionState
	calls, _ := v["methodResponses"].([]any)
	for _, c := range calls {
		c, _ := c.([]any)
		if len(c) != 3 {
			continue
		}
		if args, ok := c[1].(map[string]any); ok {
			r.placeholders(args, "state", "oldState", "newState", "queryState")
			if list, ok := args["list"].([]any); ok {
				slices.SortStableFunc(list, func(a, b any) int { return strings.Compare(recordID(a), recordID(b)) })
			}
		}
	}
	out, err := json.Marshal(v)
	if err != nil {
		return body
	}
	return out
}

func (r *recorder) placeholders(m map[string]any, keys ...string) {
	for _, k := range keys {
		s, ok := m[k].(string)
		if !ok || s == "" {
			continue
		}
		if r.states == nil {
			r.states = map[string]string{}
		}
		if _, ok := r.states[s]; !ok {
			r.states[s] = fmt.Sprintf("state-%d", len(r.states)+1)
		}
		m[k] = r.states[s]
	}
}

func recordID(v any) string {
	m, _ := v.(map[string]any)
	id, _ := m["id"].(string)
	return id
}
