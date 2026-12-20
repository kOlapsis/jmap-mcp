package tools

import (
	"strings"
	"testing"

	"github.com/mikluko/jmap/mail/email"
	"github.com/mikluko/jmap/mail/identity"
)

func TestHTMLBodies(t *testing.T) {
	const rich = "<p>Hello <strong>Alice</strong></p>"
	for _, plain := range []string{"", "Custom alternative"} {
		e := new(email.Email)
		setBodies(e, plain, rich, "", &identity.Identity{})
		want := plain
		if want == "" {
			want = "Hello Alice"
		}
		if len(e.HTMLBody) != 1 || e.HTMLBody[0].Type != "text/html" || e.BodyValues[e.HTMLBody[0].PartID].Value != rich {
			t.Fatalf("HTML body: %+v", e)
		}
		if len(e.TextBody) != 1 || e.TextBody[0].Type != "text/plain" || strings.TrimSpace(e.BodyValues[e.TextBody[0].PartID].Value) != want {
			t.Fatalf("plain alternative: %q", confirmationBody(e))
		}
		preview := confirmationBody(e)
		if !strings.Contains(preview, rich) || !strings.Contains(preview, want) {
			t.Fatal(preview)
		}
	}
}

func TestHTMLReply(t *testing.T) {
	for _, sig := range []string{"", "<b>Alice</b>"} {
		e := new(email.Email)
		setBodies(e, "", "<p>Hi</p>", "> <img>", &identity.Identity{TextSignature: "Alice <a>", HTMLSignature: sig})
		rich := e.BodyValues["html"].Value
		if sig == "" {
			sig = "Alice &lt;a&gt;"
		}
		if !strings.Contains(rich, "&gt; &lt;img&gt;") || !strings.Contains(rich, sig) || !strings.Contains(e.BodyValues["body"].Value, "> <img>\n\n-- \nAlice <a>") {
			t.Fatal(confirmationBody(e))
		}
	}
}
