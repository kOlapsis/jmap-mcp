package tools

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
	"github.com/kOlapsis/jmap-mcp/internal/testenv"
)

// The same scenario runs against Stalwart and against its recorded exchanges.
func TestGroupwareReplay(t *testing.T) {
	url := testenv.Replay(t, "testdata/groupware")
	groupwareScenario(t, &Account{Email: "alice@example.test", Client: &jmapc.Client{HTTP: http.DefaultClient, SessionURL: url}}, 0)
}

func groupwareScenario(t *testing.T, alice *Account, pause time.Duration) {
	el := &elicitations{}
	srv := New(Options{Backend: &staticBackend{accounts: []*Account{alice}}, Mode: "test"})
	cs := connect(t, srv, el.handle)
	plain := connect(t, srv, nil)
	// Stalwart indexes full text asynchronously.
	poll := func(tool string, args map[string]any, out any, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(pause) {
			callJSON(t, plain, tool, args, out)
			if done() {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s %v: %+v", tool, args, out)
			}
		}
	}
	const calendar = "Stalwart Calendar (alice@example.test)"
	const book = "Stalwart Address Book (alice@example.test)"
	if txt, failed := call(t, plain, "manage_event", map[string]any{"action": "create", "title": "x", "start": "2027-01-05", "calendar": "Nowhere", "confirm": true}); !failed || !strings.Contains(txt, "unknown calendar") {
		t.Fatalf("unknown calendar: %s", txt)
	}

	var dentist, weekly, holiday, changed struct{ ID string }
	callJSON(t, plain, "manage_event", map[string]any{"action": "create", "confirm": true, "title": "Dentist", "start": "2027-01-05T10:00", "time_zone": "Europe/Paris", "duration_minutes": 45,
		"location": "12 rue de Rivoli", "description": "Bring the card"}, &dentist)
	callJSON(t, plain, "manage_event", map[string]any{"action": "create", "confirm": true, "calendar": strings.ToUpper(calendar), "title": "Weekly sync", "start": "2027-01-04T14:00", "time_zone": "Europe/Paris",
		"recurrence": map[string]any{"frequency": "weekly", "count": 4}}, &weekly)
	callJSON(t, plain, "manage_event", map[string]any{"action": "create", "confirm": true, "title": "Holiday", "start": "2027-01-06"}, &holiday)

	type event struct {
		ID, BaseEventID, Title, Start, Duration, TimeZone string
		ShowWithoutTime                                   bool
		RecurrenceRule                                    *struct {
			Frequency string
			Count     int
		}
	}
	var found struct {
		Total  int
		Events []event
	}
	january := map[string]any{"after": "2027-01-01", "before": "2027-02-01", "calendar": calendar}
	callJSON(t, plain, "search_events", january, &found)
	var titles []string
	for _, e := range found.Events {
		titles = append(titles, e.Title)
	}
	if got := strings.Join(titles, ","); got != "Weekly sync,Dentist,Holiday,Weekly sync,Weekly sync,Weekly sync" || found.Total != 6 ||
		found.Events[3].BaseEventID != weekly.ID || found.Events[3].Start != "2027-01-11T14:00:00" || found.Events[3].TimeZone != "Europe/Paris" ||
		!found.Events[2].ShowWithoutTime || found.Events[2].ID != holiday.ID || found.Events[2].Duration != "P1D" {
		t.Fatalf("january: %+v", found)
	}
	moved, deleted := found.Events[3], found.Events[4]
	var series struct{ Event event }
	callJSON(t, plain, "get_event", map[string]any{"id": weekly.ID}, &series)
	if rule := series.Event.RecurrenceRule; rule == nil || rule.Frequency != "weekly" || rule.Count != 4 {
		t.Fatalf("weekly series: %+v", series.Event)
	}
	poll("search_events", map[string]any{"text": "dentist"}, &found, func() bool { return found.Total == 1 })
	if len(found.Events) != 1 || found.Events[0].ID != dentist.ID || found.Events[0].Duration != "PT45M" {
		t.Fatalf("text search: %+v", found)
	}
	if txt, failed := call(t, plain, "search_events", map[string]any{"calendar": "Nowhere"}); !failed || !strings.Contains(txt, "unknown calendar") {
		t.Fatalf("unknown calendar: %s", txt)
	}
	callJSON(t, plain, "manage_event", map[string]any{"action": "update", "confirm": true, "id": moved.ID, "start": "2027-01-11T16:00"}, &changed)
	remove := func(tool, id, detail string) {
		t.Helper()
		args := map[string]any{"action": "delete", "id": id}
		if txt, failed := call(t, plain, tool, args); !failed || !strings.Contains(txt, "confirm=true") {
			t.Fatalf("deletion without confirmation: %s", txt)
		}
		before := len(el.asked)
		callJSON(t, cs, tool, args, &changed)
		if changed.ID != id || len(el.asked) != before+1 || !strings.Contains(el.asked[before], detail) {
			t.Fatalf("deletion: %+v %q", changed, el.asked)
		}
	}
	remove("manage_event", deleted.ID, "2027-01-18T14:00:00")
	callJSON(t, plain, "manage_event", map[string]any{"action": "update", "confirm": true, "id": weekly.ID, "title": "Team sync", "recurrence": map[string]any{"frequency": "weekly", "count": 5}}, &changed)
	callJSON(t, plain, "manage_event", map[string]any{"action": "delete", "confirm": true, "id": dentist.ID}, &changed)
	callJSON(t, plain, "search_events", map[string]any{"after": "2027-01-01", "before": "2027-02-02"}, &found)
	if found.Total != 5 || len(found.Events) != 5 || found.Events[0].Title != "Team sync" || found.Events[2].Start != "2027-01-11T16:00:00" ||
		found.Events[3].Start != "2027-01-25T14:00:00" || found.Events[4].Start != "2027-02-01T14:00:00" {
		t.Fatalf("series after the changes: %+v", found)
	}

	var bob struct{ ID string }
	callJSON(t, plain, "manage_contact", map[string]any{"action": "create", "confirm": true, "address_book": book, "name": "Bob Martin", "emails": []string{"bob@example.org"},
		"phones": []string{"+33 6 12 34 56 78"}, "organization": "ACME", "notes": "Met at FOSDEM"}, &bob)
	var contacts struct {
		Total    int
		Contacts []struct{ ID string }
	}
	poll("search_contacts", map[string]any{"text": "acme", "address_book": strings.ToLower(book)}, &contacts, func() bool { return contacts.Total == 1 })
	if len(contacts.Contacts) != 1 || contacts.Contacts[0].ID != bob.ID {
		t.Fatalf("contact search: %+v", contacts)
	}
	callJSON(t, plain, "manage_contact", map[string]any{"action": "update", "confirm": true, "id": bob.ID, "phones": []string{"+33 1 23 45 67 89", "+33 6 00 00 00 00"}, "notes": ""}, &changed)
	var updated struct {
		Contact struct{ Phones, Notes, Organizations map[string]any }
	}
	callJSON(t, plain, "get_contact", map[string]any{"id": bob.ID}, &updated)
	if len(updated.Contact.Phones) != 2 || len(updated.Contact.Notes) != 0 || len(updated.Contact.Organizations) != 1 {
		t.Fatalf("updated contact: %+v", updated)
	}
	remove("manage_contact", bob.ID, "bob@example.org")
}
