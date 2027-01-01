package tools

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
)

// A group mailbox in the session of the connected account is listed as shared and reachable by name;
// it is never the implicit account, and calendar tools refuse it.
func TestSharedMailboxes(t *testing.T) {
	var mu sync.Mutex
	var queried []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			mail := map[string]any{"urn:ietf:params:jmap:mail": map[string]any{}}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"capabilities": map[string]any{"urn:ietf:params:jmap:core": map[string]any{}, "urn:ietf:params:jmap:mail": map[string]any{},
					"urn:ietf:params:jmap:calendars": map[string]any{}},
				"accounts": map[string]any{
					"a": map[string]any{"name": "alice@example.test", "isPersonal": true, "accountCapabilities": mail},
					"g": map[string]any{"name": "team@example.test", "isPersonal": false, "accountCapabilities": mail},
					"x": map[string]any{"name": "bob@example.test", "isPersonal": false,
						"accountCapabilities": map[string]any{"urn:ietf:params:jmap:calendars": map[string]any{}}},
				},
				"primaryAccounts": map[string]any{"urn:ietf:params:jmap:mail": "a", "urn:ietf:params:jmap:calendars": "a"},
				"username":        "alice@example.test", "apiUrl": srv.URL + "/api", "state": "s",
			})
			return
		}
		var req struct {
			MethodCalls [][]json.RawMessage `json:"methodCalls"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var responses []any
		for _, mc := range req.MethodCalls {
			var name, callID string
			var args map[string]any
			_ = json.Unmarshal(mc[0], &name)
			_ = json.Unmarshal(mc[1], &args)
			_ = json.Unmarshal(mc[2], &callID)
			acct, _ := args["accountId"].(string)
			mu.Lock()
			queried = append(queried, name+"@"+acct)
			mu.Unlock()
			responses = append(responses, []any{name, map[string]any{"accountId": acct, "state": "1", "notFound": []any{},
				"list": []any{map[string]any{"id": "m-" + acct, "name": "Inbox of " + acct, "role": "inbox", "totalEmails": 1, "unreadEmails": 0}}}, callID})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"methodResponses": responses, "sessionState": "s"})
	}))
	defer srv.Close()
	acct := &Account{Email: "alice@example.test", Client: &jmapc.Client{HTTP: srv.Client(), SessionURL: srv.URL + "/session"}}
	cs := connect(t, New(Options{Backend: &staticBackend{accounts: []*Account{acct}}}), nil)

	var list struct {
		Accounts []struct {
			Email   string `json:"email"`
			Default bool   `json:"default"`
			Shared  bool   `json:"shared"`
			Via     string `json:"via"`
		} `json:"accounts"`
	}
	callJSON(t, cs, "list_accounts", nil, &list)
	if len(list.Accounts) != 2 || list.Accounts[0].Email != "alice@example.test" || !list.Accounts[0].Default || list.Accounts[0].Shared ||
		list.Accounts[1].Email != "team@example.test" || !list.Accounts[1].Shared || list.Accounts[1].Default || list.Accounts[1].Via != "alice@example.test" {
		t.Fatalf("accounts %+v", list.Accounts)
	}

	if txt, isErr := call(t, cs, "list_mailboxes", map[string]any{"account": "team@example.test"}); isErr || !strings.Contains(txt, "Inbox of g") {
		t.Fatalf("shared mailbox listing: %s", txt)
	}
	if txt, isErr := call(t, cs, "list_mailboxes", nil); isErr || !strings.Contains(txt, "Inbox of a") {
		t.Fatalf("implicit account must be the connected one, not a choice: %s", txt)
	}
	if txt, isErr := call(t, cs, "list_calendars", map[string]any{"account": "team@example.test"}); !isErr || !strings.Contains(txt, "shared mailbox") {
		t.Fatalf("calendar on a shared mailbox: %v %s", isErr, txt)
	}
	if txt, isErr := call(t, cs, "list_mailboxes", map[string]any{"account": "bob@example.test"}); !isErr || !strings.Contains(txt, "team@example.test") {
		t.Fatalf("an account without mail must stay hidden: %s", txt)
	}
	for _, q := range queried {
		if strings.HasSuffix(q, "@x") {
			t.Fatalf("queried the non-mail account: %v", queried)
		}
	}
}
