package testenv

import "testing"

func TestRecordingsAreStable(t *testing.T) {
	record := func(session, api string) []string {
		r := &recorder{}
		return []string{string(r.stable([]byte(session))), string(r.stable([]byte(api)))}
	}
	first := record(`{"state":"5db995ef","apiUrl":"https://mail.example.test/jmap/"}`,
		`{"sessionState":"5db995ef","methodResponses":[["Mailbox/get",{"state":"sai","list":[{"id":"d","name":"Drafts"},{"id":"a","name":"Inbox"}]},"0"],`+
			`["Email/query",{"queryState":"sai","ids":["b","a"],"total":2},"1"]]}`)
	second := record(`{"state":"8b386da3","apiUrl":"https://mail.example.test/jmap/"}`,
		`{"sessionState":"8b386da3","methodResponses":[["Mailbox/get",{"state":"sbe","list":[{"id":"a","name":"Inbox"},{"id":"d","name":"Drafts"}]},"0"],`+
			`["Email/query",{"queryState":"sbe","ids":["b","a"],"total":2},"1"]]}`)
	if first[0] != second[0] || first[1] != second[1] {
		t.Fatalf("two recordings of the same exchanges differ:\n%s\n%s", first, second)
	}
	want := `{"methodResponses":[["Mailbox/get",{"list":[{"id":"a","name":"Inbox"},{"id":"d","name":"Drafts"}],"state":"state-2"},"0"],` +
		`["Email/query",{"ids":["b","a"],"queryState":"state-2","total":2},"1"]],"sessionState":"state-1"}`
	if first[1] != want {
		t.Fatalf("API response\n got %s\nwant %s", first[1], want)
	}
}

func TestRecordedRequestsAreStable(t *testing.T) {
	r := &recorder{}
	a := r.stableRequest([]byte(`{"using":["urn:ietf:params:jmap:mail","urn:ietf:params:jmap:core"],"methodCalls":[["Mailbox/get",{"accountId":"b","ids":null},"0"]]}`))
	b := r.stableRequest([]byte(`{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Mailbox/get",{"accountId":"b","ids":null},"0"]]}`))
	if string(a) != string(b) {
		t.Fatalf("capability order kept:\n%s\n%s", a, b)
	}
}

func TestReplayWritePreconditions(t *testing.T) {
	r := &recorder{}
	r.stable([]byte(`{"methodResponses":[["CalendarEvent/get",{"state":"abc"},"0"]]}`))
	got := r.stableRequest([]byte(`{"using":[],"methodCalls":[["CalendarEvent/set",{"ifInState":"abc","destroy":["a"]},"0"]]}`))
	want := callsKey([]byte(`{"using":[],"methodCalls":[["CalendarEvent/set",{"ifInState":"state-1","destroy":["a"]},"0"]]}`))
	if callsKey(got) != want {
		t.Fatalf("condition %s", got)
	}
	other := r.stableRequest([]byte(`{"using":[],"methodCalls":[["CalendarEvent/set",{"ifInState":"def","destroy":["a"]},"0"]]}`))
	if callsKey(other) == want {
		t.Fatal("write against a different state matched")
	}
}
