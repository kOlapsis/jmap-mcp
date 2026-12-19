package tools

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mikluko/jmap"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
	"github.com/kOlapsis/jmap-mcp/internal/store"
)

func TestSenderPermissions(t *testing.T) {
	const personal = "alice@example.test"
	const work = "alice@company.test"
	var submissions atomic.Int32
	client := testClient(t, map[jmap.URI]string{jmapc.CapMail: "mail", jmapc.CapSubmission: "mail"}, func(name string, args map[string]any) any {
		switch name {
		case "Identity/get":
			return map[string]any{"list": []map[string]string{{"id": "a", "email": personal}, {"id": "b", "email": work}}}
		case "Mailbox/get":
			return map[string]any{"list": []map[string]string{{"id": "d", "role": "drafts"}}}
		case "Email/get":
			return map[string]any{"list": []any{map[string]any{"id": "d1", "keywords": map[string]bool{"$draft": true}, "from": []map[string]string{{"email": personal}}}}}
		case "Email/set":
			return map[string]any{"created": map[string]any{"draft": map[string]string{"id": "d1"}}}
		case "EmailSubmission/set":
			submitted := args["create"].(map[string]any)["send"].(map[string]any)
			if submitted["identityId"] != "b" {
				t.Errorf("identity %v", submitted)
			}
			submissions.Add(1)
			return map[string]any{"created": map[string]any{"send": map[string]string{"id": "s1"}}}
		}
		t.Error(name)
		return nil
	})
	dir := t.TempDir()
	open := func() *store.Store {
		db, err := store.Open(dir, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	a := &Account{ID: "first", Email: personal, Client: client, Default: true}
	b := &staticBackend{accounts: []*Account{a, {ID: "second", Email: "bob@example.test", Client: client}}}
	first := open()
	opts := Options{Mode: "stdio", Backend: b, SendEnabled: true, Permissions: first}
	srv := New(opts)
	plain := connect(t, srv, nil)
	grant := map[string]any{"action": "grant", "sender": work}
	if msg, failed := call(t, plain, "send_permissions", grant); !failed || !strings.Contains(msg, "interactive") {
		t.Fatalf("grant without form: %s", msg)
	}
	decline := connect(t, srv, func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		return &mcp.ElicitResult{Action: "decline"}, nil
	})
	if msg, failed := call(t, decline, "send_permissions", grant); !failed {
		t.Fatalf("declined grant: %s", msg)
	}
	el := &elicitations{}
	interactive := connect(t, srv, el.handle)
	for _, sender := range []string{"*@company.test", "dave@company.test", "b"} {
		if msg, failed := call(t, interactive, "send_permissions", map[string]any{"action": "grant", "sender": sender}); !failed {
			t.Fatal(msg)
		}
	}
	var permissions struct {
		Senders []string `json:"authorized_senders"`
	}
	callJSON(t, interactive, "send_permissions", grant, &permissions)
	if len(permissions.Senders) != 1 || permissions.Senders[0] != work || len(el.asked) != 1 || !strings.Contains(el.asked[0], personal) || !strings.Contains(el.asked[0], work) {
		t.Fatalf("permissions %+v prompts %v", permissions, el.asked)
	}
	first.Close()
	db := open()
	defer db.Close()
	opts.Permissions = db
	plain = connect(t, New(opts), nil)
	send := map[string]any{"identity": "b", "to": []string{"carol@example.org"}, "body": "Hello"}
	var sent struct {
		Sent bool
		From string
	}
	callJSON(t, plain, "send_email", send, &sent)
	if !sent.Sent || sent.From != work {
		t.Fatalf("not sent: %+v", sent)
	}
	if msg, failed := call(t, plain, "send_email", map[string]any{"identity": work, "draft_id": "d1"}); !failed || !strings.Contains(msg, "does not match") {
		t.Fatal(msg)
	}
	needsConfirmation := func() {
		t.Helper()
		if msg, failed := call(t, plain, "send_email", send); !failed || !strings.Contains(msg, "confirm=true") {
			t.Fatalf("unexpected send: %s", msg)
		}
	}
	send["identity"] = personal
	needsConfirmation()
	send["identity"] = work
	send["account"] = "bob@example.test"
	needsConfirmation()
	delete(send, "account")
	callJSON(t, plain, "send_permissions", map[string]any{"action": "revoke", "sender": work}, &permissions)
	if len(permissions.Senders) != 0 {
		t.Fatal(permissions)
	}
	needsConfirmation()
	if submissions.Load() != 1 {
		t.Fatalf("submissions %d", submissions.Load())
	}
	opts.ReadOnly = true
	if names := toolNames(t, connect(t, New(opts), nil)); strings.Contains(names, "send_") {
		t.Fatal(names)
	}
}

func TestHTTPPermissionScope(t *testing.T) {
	client := testClient(t, map[jmap.URI]string{jmapc.CapMail: "mail"}, nil)
	s := New(Options{Mode: "http"})
	m := &mailContext{acct: &Account{ID: "id", Email: "alice@example.org"}, c: client, id: "mail"}
	req := &mcp.CallToolRequest{}
	if _, err := s.permissionScope(t.Context(), req, m); err == nil {
		t.Fatal("missing client id accepted")
	}
	scope := func(id string) string {
		req.Extra = &mcp.RequestExtra{TokenInfo: &auth.TokenInfo{Extra: map[string]any{"client_id": id}}}
		v, err := s.permissionScope(t.Context(), req, m)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if scope("client-a") == scope("client-b") {
		t.Fatal("scope shared across clients")
	}
}
