package tools

import (
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
	"github.com/kOlapsis/jmap-mcp/internal/mailview"
	"github.com/kOlapsis/jmap-mcp/internal/testenv"
)

func testAttachmentRoot(t *testing.T) *os.Root {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "report.bin"), []byte{0, 1, 2, 255}, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func TestPrepareAttachments(t *testing.T) {
	root := testAttachmentRoot(t)
	outside := filepath.Join(t.TempDir(), "private")
	if err := os.WriteFile(outside, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root.Name(), "escape")); err != nil {
		t.Skip(err)
	}
	s := New(Options{Mode: "stdio", AttachmentRoot: root})
	for _, in := range []attachmentInput{
		{Path: "../private"}, {Path: outside}, {Path: "escape"}, {Path: "."}, {Name: "empty"},
		{Path: "report.bin", Text: ptr("payload")}, {Base64: ptr("!"), Name: "bad.bin"},
		{Name: "bad\nname", Text: ptr("x")}, {Name: "file", Type: "bad", Text: ptr("x")},
	} {
		if _, err := s.prepareAttachments(t.Context(), nil, []attachmentInput{in}); err == nil {
			t.Errorf("accepted %+v", in)
		}
	}
	inputs := []attachmentInput{{Path: "report.bin"}, {Name: "empty.txt", Text: ptr("")}, {Name: "b.bin", Base64: ptr("AAEC/w==")}}
	a, err := s.prepareAttachments(t.Context(), nil, inputs)
	if err != nil || len(a) != 3 || a[0].name != "report.bin" || a[0].size != 4 || a[1].size != 0 || string(a[2].data) != string(a[0].data) {
		t.Fatalf("%v %v", a, err)
	}
	for _, opts := range []Options{{Mode: "stdio"}, {Mode: "http", AttachmentRoot: root}} {
		if _, err := New(opts).prepareAttachments(t.Context(), nil, inputs); err == nil {
			t.Fatal("local file access should be disabled")
		}
	}
}

func TestAttachmentFormatsAndReuse(t *testing.T) {
	c := &jmapc.Client{HTTP: http.DefaultClient, SessionURL: testenv.Replay(t, "testdata/read")}
	a := &Account{Email: "alice@example.test", Client: c}
	b := &staticBackend{accounts: []*Account{a}}
	s := New(Options{Backend: b})
	cs := connect(t, s, nil)
	var search struct{ Emails []mailview.Summary }
	callJSON(t, cs, "search_emails", map[string]any{"has_attachment": true}, &search)
	var msg mailview.Message
	callJSON(t, cs, "get_email", map[string]any{"id": search.Emails[0].ID, "max_body_length": 5}, &msg)
	att := msg.Attachments[1]
	args := map[string]any{"email_id": msg.ID, "attachment_id": att.ID, "format": "base64"}
	var result struct{ Base64, Location string }
	callJSON(t, cs, "get_attachment", args, &result)
	data, err := base64.StdEncoding.DecodeString(result.Base64)
	if err != nil || len(data) != int(att.Size) || !strings.HasPrefix(string(data), "\x89PNG") {
		t.Fatal(result)
	}
	args["format"] = "location"
	callJSON(t, cs, "get_attachment", args, &result)
	if !strings.HasSuffix(result.Location, att.ID) || len(b.links) != 1 {
		t.Fatal(result)
	}
	m := &mailContext{acct: a, c: c, id: "c"}
	inputs := []attachmentInput{{EmailID: msg.ID, AttachmentID: att.ID}}
	pending, err := s.prepareAttachments(t.Context(), m, inputs)
	if err != nil {
		t.Fatal(err)
	}
	part, err := pending[0].part(t.Context(), m)
	if err != nil || string(part.BlobID) != att.ID || part.Name != att.Name || part.Type != att.Type {
		t.Fatalf("reuse %+v %v", part, err)
	}
	inputs[0].AttachmentID = "unrelated"
	if _, err := s.prepareAttachments(t.Context(), m, inputs); err == nil {
		t.Fatal("accepted unrelated blob")
	}
}
