package tools

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/mikluko/jmap"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
)

// Serve a JMAP session whose primary accounts can differ for each data type.
func testClient(t *testing.T, primary map[jmap.URI]string, invoke func(string, map[string]any) any) *jmapc.Client {
	t.Helper()
	caps := map[jmap.URI]any{jmapc.CapCore: map[string]any{}}
	for cap := range primary {
		caps[cap] = map[string]any{}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "GET" {
			json.NewEncoder(w).Encode(map[string]any{"apiUrl": "/api", "capabilities": caps, "primaryAccounts": primary})
			return
		}
		var request struct {
			Calls [][]any    `json:"methodCalls"`
			Using []jmap.URI `json:"using"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		var responses [][]any
		for _, c := range request.Calls {
			name, args := c[0].(string), c[1].(map[string]any)
			for _, cap := range []jmap.URI{jmapc.CapCalendars, jmapc.CapContacts} {
				if args["accountId"] == primary[cap] && !slices.Contains(request.Using, cap) {
					t.Errorf("missing %s", cap)
				}
			}
			responses = append(responses, []any{name, invoke(name, args), c[2]})
		}
		json.NewEncoder(w).Encode(map[string]any{"methodResponses": responses})
	}))
	t.Cleanup(srv.Close)
	return &jmapc.Client{SessionURL: srv.URL, HTTP: srv.Client()}
}

func TestCollections(t *testing.T) {
	c := testClient(t, map[jmap.URI]string{jmapc.CapMail: "mail", jmapc.CapCalendars: "agenda", jmapc.CapContacts: "people"}, func(method string, args map[string]any) any {
		switch method {
		case "CalendarEvent/query":
			f := args["filter"].(map[string]any)
			if args["accountId"] != "agenda" || f["after"] != "2027-01-02T08:00:00" || f["inCalendar"] != "work" || args["expandRecurrences"] != true || args["limit"] != float64(maxLimit) {
				t.Errorf("query %v", args)
			}
			return map[string]any{"position": 2, "ids": []string{"e2", "e1"}, "total": 8}
		case "CalendarEvent/get":
			if args["accountId"] != "agenda" || args["#ids"] == nil {
				t.Errorf("get %v", args)
			}
			return map[string]any{"list": []map[string]string{{"id": "e1"}, {"id": "e2"}}}
		case "ContactCard/get":
			if args["accountId"] != "people" {
				t.Errorf("get %v", args)
			}
			return map[string]any{"list": []map[string]string{{"id": "p1"}}, "state": "s1"}
		case "ContactCard/set":
			if args["accountId"] != "people" || args["ifInState"] != "s1" {
				t.Errorf("update %v", args)
			}
			return map[string]any{"notUpdated": map[string]any{"p1": map[string]string{"type": "forbidden"}}}
		}
		t.Errorf("unexpected method %s", method)
		return nil
	})
	mailOnly := testClient(t, map[jmap.URI]string{jmapc.CapMail: "mail"}, func(string, map[string]any) any { t.Error("wrong account"); return nil })
	b := &staticBackend{accounts: []*Account{{Email: "alice@test", Client: c, Default: true}, {Email: "bob@test", Client: mailOnly}}}
	cs := connect(t, New(Options{Backend: b}), nil)
	var page struct {
		Events []struct{ ID string }
		Next   int `json:"next_position"`
	}
	callJSON(t, cs, "search_events", map[string]any{"after": "2027-01-02T10:00:00+02:00", "before": "2027-01-03", "position": 2, "limit": 500, "calendar_id": "work"}, &page)
	if page.Next != 4 || len(page.Events) != 2 || page.Events[0].ID != "e2" {
		t.Fatalf("page %+v", page)
	}
	if msg, failed := call(t, cs, "manage_contact", map[string]any{"action": "update", "id": "p1", "name": "Alice", "confirm": true}); !failed || !strings.Contains(msg, "forbidden") {
		t.Fatal(msg)
	}
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"search_contacts", map[string]any{"account": "bob@test"}},
		{"search_events", map[string]any{"before": "2027-01-01", "after": "2027-01-02"}},
		{"manage_contact", map[string]any{"action": "create", "address_book_id": "b", "name": "Sam", "emails": []string{"bad"}}},
		{"manage_event", map[string]any{"action": "create", "title": "Lunch", "start": "2027-01-01", "calendar_id": "work"}},
		{"manage_event", map[string]any{"action": "update", "id": "e", "duration_minutes": -1}},
	} {
		if msg, failed := call(t, cs, tc.name, tc.args); !failed {
			t.Fatalf("%s: %s", tc.name, msg)
		}
	}
	names := toolNames(t, connect(t, New(Options{Backend: b, ReadOnly: true}), nil))
	for _, tool := range []string{"list_calendars", "search_events", "get_event", "list_address_books", "search_contacts", "get_contact"} {
		if !strings.Contains(names, tool) {
			t.Errorf("missing %s: %s", tool, names)
		}
	}
	if strings.Contains(names, "manage_") {
		t.Fatal(names)
	}
}

func TestPickCollection(t *testing.T) {
	work := map[string]any{"id": "w", "name": "Work"}
	home := map[string]any{"id": "h", "name": "Home", "isDefault": true}
	dup := map[string]any{"id": "other", "name": "WORK", "isDefault": true}
	for _, tc := range []struct {
		list            []map[string]any
		ref, want, fail string
	}{
		{[]map[string]any{work, home}, "", "h", ""},
		{[]map[string]any{work}, "", "w", ""},
		{[]map[string]any{work, home}, " wOrK ", "w", ""},
		{[]map[string]any{dup, work}, "w", "w", ""},
		{[]map[string]any{{"id": "another", "name": "w"}, work}, "w", "w", ""},
		{[]map[string]any{work, dup}, "work", "", "ambiguous"},
		{[]map[string]any{work, home}, "missing", "", "unknown"},
		{[]map[string]any{home}, "  ", "", "blank"},
		{[]map[string]any{home, dup}, "", "", "no unique default"},
		{[]map[string]any{work, {"id": "other"}}, "", "", "no unique default"},
		{nil, "", "", "no unique default"},
	} {
		got, err := pickCollection(tc.list, tc.ref, "calendar")
		if got != tc.want || (tc.fail == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.fail) {
			t.Errorf("pick %q from %v: got %q, %v", tc.ref, tc.list, got, err)
		}
	}
}

func TestGroupwareValidation(t *testing.T) {
	c := testClient(t, map[jmap.URI]string{jmapc.CapCalendars: "agenda", jmapc.CapContacts: "people"}, func(method string, args map[string]any) any {
		if method == "CalendarEvent/get" {
			return map[string]any{"list": []map[string]string{{"id": "occurrence", "baseEventId": "series"}}, "state": "s1"}
		}
		t.Errorf("unexpected %s %v", method, args)
		return nil
	})
	cs := connect(t, New(Options{Backend: &staticBackend{accounts: []*Account{{Email: "alice@test", Client: c}}}}), nil)
	for _, tc := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"search_events", map[string]any{"calendar": "Work", "calendar_id": "h"}, "either"},
		{"manage_contact", map[string]any{"action": "create", "name": "Bob", "address_book": "Work", "address_book_id": "h"}, "either"},
		{"manage_event", map[string]any{"action": "create", "title": "Lunch", "start": "2027-01-05T10:00+01:00"}, "without offset"},
		{"manage_event", map[string]any{"action": "create", "title": "Lunch", "start": "2027-01-05T10:00", "time_zone": "Mars/Olympus"}, "unknown time zone"},
		{"manage_event", map[string]any{"action": "update", "id": "occurrence", "recurrence": map[string]any{"frequency": "weekly"}, "confirm": true}, "baseEventId"},
	} {
		if msg, failed := call(t, cs, tc.tool, tc.args); !failed || !strings.Contains(msg, tc.want) {
			t.Errorf("%s %v: %s", tc.tool, tc.args, msg)
		}
	}
}

func TestRecurrenceRule(t *testing.T) {
	for _, in := range []recurrenceInput{
		{Frequency: "fortnightly"},
		{Frequency: "daily", Count: ptr(0)},
		{Frequency: "daily", Interval: ptr(-1)},
		{Frequency: "weekly", Days: []string{"mo", "tomorrow"}},
		{Frequency: "monthly", Until: "2027-02-29"},
		{Frequency: "yearly", Until: "2027-01-01", Count: ptr(4)},
	} {
		if rule, err := in.rule(); err == nil {
			t.Errorf("%+v accepted as %v", in, rule)
		}
	}
	in := recurrenceInput{Frequency: "Weekly", Interval: ptr(2), Days: []string{"Mo", "we"}, Until: "2027-01-31"}
	rule, err := in.rule()
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(rule)
	if err != nil || string(got) != `{"byDay":[{"day":"mo"},{"day":"we"}],"frequency":"weekly","interval":2,"until":"2027-01-31T23:59:59"}` {
		t.Fatalf("rule %s, %v", got, err)
	}
}
