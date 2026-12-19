//go:build integration

package tools

import (
	"strings"
	"testing"
	"time"

	"github.com/kOlapsis/jmap-mcp/internal/mailview"
	"github.com/kOlapsis/jmap-mcp/internal/store"
	"github.com/kOlapsis/jmap-mcp/internal/testenv"
)

func TestStalwartReadTools(t *testing.T) {
	sw := testenv.Start(t)
	alice := sw.CreateUser(t, "alice", "alice-password-1")
	sw.Seed(t, alice, "alice-password-1", testenv.Fixtures...)
	readScenario(t, &Account{Email: alice, Client: sw.Login(t, alice, "alice-password-1")})
}

func TestStalwartWriteTools(t *testing.T) {
	sw := testenv.Start(t)
	alice := sw.CreateUser(t, "alice", "alice-password-1")
	bob := sw.CreateUser(t, "bob", "bob-password-1")
	sw.Seed(t, alice, "alice-password-1", testenv.Fixtures...)
	bobAccount := sw.AccountID(t, bob, "bob-password-1")
	delivered := func(subject string) bool {
		res := sw.JMAP(t, bob, "bob-password-1", []any{[]any{"Email/query", map[string]any{"accountId": bobAccount, "filter": map[string]any{"subject": subject}}, "q"}})
		return !strings.Contains(string(res[0][1]), `"ids":[]`)
	}
	writeScenario(t, &Account{Email: alice, Client: sw.Login(t, alice, "alice-password-1")}, bob, delivered)
}

func TestStalwartGroupware(t *testing.T) {
	sw := testenv.Start(t)
	alice := sw.CreateUser(t, "alice", "alice-password-1")
	groupwareScenario(t, &Account{Email: alice, Client: sw.Login(t, alice, "alice-password-1")}, 250*time.Millisecond)
}

func TestStalwartCalendarsAndContacts(t *testing.T) {
	sw := testenv.Start(t)
	alice := sw.CreateUser(t, "alice", "alice-password-1")
	acct := &Account{Email: alice, Client: sw.Login(t, alice, "alice-password-1")}
	b := &staticBackend{accounts: []*Account{acct}}
	ro := connect(t, New(Options{Backend: b, ReadOnly: true}), nil)
	if names := toolNames(t, ro); strings.Contains(names, "manage_") {
		t.Fatal(names)
	}
	cs := connect(t, New(Options{Backend: b}), nil)
	var calendars struct{ Calendars []struct{ ID string } }
	var books struct {
		AddressBooks []struct{ ID string } `json:"address_books"`
	}
	callJSON(t, ro, "list_calendars", nil, &calendars)
	callJSON(t, ro, "list_address_books", nil, &books)
	if len(calendars.Calendars) == 0 || len(books.AddressBooks) == 0 {
		t.Fatal("missing default calendar or address book")
	}
	cal, book := calendars.Calendars[0].ID, books.AddressBooks[0].ID
	var event, contact struct{ ID string }
	callJSON(t, cs, "manage_event", map[string]any{"action": "create", "calendar_id": cal, "title": "Project lunch", "start": "2027-03-08T12:00:00", "time_zone": "Europe/Paris", "location": "Cafe", "confirm": true}, &event)
	callJSON(t, cs, "manage_contact", map[string]any{"action": "create", "address_book_id": book, "name": "Diane", "emails": []string{"diane@example.org"}, "phones": []string{"0123456"}, "organization": "Example", "notes": "New lead", "confirm": true}, &contact)
	var eventPage struct{ Events []struct{ ID string } }
	var contactPage struct{ Contacts []struct{ ID string } }
	callJSON(t, ro, "search_events", map[string]any{"calendar_id": cal, "after": "2027-03-08", "before": "2027-03-09"}, &eventPage)
	callJSON(t, ro, "search_contacts", map[string]any{"address_book_id": book}, &contactPage)
	if len(eventPage.Events) != 1 || eventPage.Events[0].ID != event.ID || len(contactPage.Contacts) != 1 || contactPage.Contacts[0].ID != contact.ID {
		t.Fatalf("events %+v contacts %+v", eventPage, contactPage)
	}
	var updated struct{ ID string }
	callJSON(t, cs, "manage_event", map[string]any{"action": "update", "id": event.ID, "title": "Team lunch", "confirm": true}, &updated)
	callJSON(t, cs, "manage_contact", map[string]any{"action": "update", "id": contact.ID, "name": "Diane Doe", "phones": []string{}, "confirm": true}, &updated)
	for _, tc := range []struct{ typ, id, want, keep string }{{"event", event.ID, "Team lunch", "Europe/Paris"}, {"contact", contact.ID, "Diane Doe", "diane@example.org"}} {
		got, failed := call(t, ro, "get_"+tc.typ, map[string]any{"id": tc.id})
		if failed || !strings.Contains(got, tc.want) || !strings.Contains(got, tc.keep) || strings.Contains(got, "0123456") {
			t.Fatalf("%s read: %s", tc.typ, got)
		}
		args := map[string]any{"action": "delete", "id": tc.id}
		if msg, failed := call(t, cs, "manage_"+tc.typ, args); !failed || !strings.Contains(msg, "confirm=true") {
			t.Fatal(msg)
		}
		args["confirm"] = true
		callJSON(t, cs, "manage_"+tc.typ, args, &updated)
		if msg, failed := call(t, ro, "get_"+tc.typ, map[string]any{"id": tc.id}); !failed || !strings.Contains(msg, "not found") {
			t.Fatal(msg)
		}
	}

	// A local time stays fixed across the Paris daylight saving transition.
	callJSON(t, cs, "manage_event", map[string]any{
		"action": "create", "calendar_id": cal, "title": "Standup", "confirm": true,
		"start": "2027-03-15T09:00", "time_zone": "Europe/Paris",
		"recurrence": map[string]any{"frequency": "weekly", "interval": 2, "days": []string{"mo", "we"}, "until": "2027-03-29"},
	}, &event)
	var occurrences struct {
		Events []struct{ Start, BaseEventID string }
	}
	callJSON(t, ro, "search_events", map[string]any{"calendar_id": cal, "after": "2027-03-01", "before": "2027-04-15"}, &occurrences)
	var starts []string
	for _, e := range occurrences.Events {
		if e.BaseEventID != event.ID {
			t.Fatalf("unexpected series: %+v", e)
		}
		starts = append(starts, e.Start)
	}
	if strings.Join(starts, ",") != "2027-03-15T09:00:00,2027-03-17T09:00:00,2027-03-29T09:00:00" {
		t.Fatalf("recurrence: %v", starts)
	}
}

func TestStalwartSenderAndAttachments(t *testing.T) {
	sw := testenv.Start(t)
	alice := sw.CreateUser(t, "alice", "alice-password-1")
	bob := sw.CreateUser(t, "bob", "bob-password-1")
	acct := &Account{Email: alice, Client: sw.Login(t, alice, "alice-password-1")}
	db, err := store.Open(t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := New(Options{Mode: "stdio", Backend: &staticBackend{accounts: []*Account{acct}}, SendEnabled: true, Permissions: db, AttachmentRoot: testAttachmentRoot(t)})
	el := &elicitations{}
	cs := connect(t, srv, el.handle)
	var draft struct{ ID string }
	callJSON(t, cs, "create_draft", map[string]any{"subject": "Report", "attachments": []any{map[string]string{"path": "report.bin"}}}, &draft)
	var msg mailview.Message
	callJSON(t, cs, "get_email", map[string]any{"id": draft.ID}, &msg)
	if len(msg.Attachments) != 1 || msg.Attachments[0].Name != "report.bin" {
		t.Fatal(msg)
	}
	reference := map[string]string{"email_id": draft.ID, "attachment_id": msg.Attachments[0].ID}
	var result map[string]any
	callJSON(t, cs, "send_permissions", map[string]any{"action": "grant", "sender": alice}, &result)
	callJSON(t, cs, "send_email", map[string]any{"identity": alice, "to": []string{bob}, "subject": "Copy", "body": "See attached", "attachments": []any{reference, map[string]string{"name": "copy.bin", "base64": "AAEC/w=="}}}, &result)
	if len(el.asked) != 1 || result["sent"] != true {
		t.Fatalf("submission %+v prompts %v", result, el.asked)
	}
	callJSON(t, cs, "get_email", map[string]any{"id": result["email_id"]}, &msg)
	if len(msg.Attachments) != 2 {
		t.Fatal(msg)
	}
	for _, att := range msg.Attachments {
		var content struct{ Base64 string }
		callJSON(t, cs, "get_attachment", map[string]any{"email_id": msg.ID, "attachment_id": att.ID, "format": "base64"}, &content)
		if content.Base64 != "AAEC/w==" {
			t.Fatalf("content %q", content.Base64)
		}
	}
}
