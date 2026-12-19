package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"path/filepath"
	"strings"

	"github.com/mikluko/jmap"
	"github.com/mikluko/jmap/mail/email"
)

type attachmentInput struct {
	Name         string  `json:"name,omitempty" jsonschema:"file name, required for text or base64"`
	Type         string  `json:"type,omitempty" jsonschema:"MIME type, guessed from the file name when omitted"`
	Text         *string `json:"text,omitempty" jsonschema:"file contents as text"`
	Base64       *string `json:"base64,omitempty" jsonschema:"binary file contents in base64"`
	Path         string  `json:"path,omitempty" jsonschema:"stdio only, file relative to --attachment-dir"`
	EmailID      string  `json:"email_id,omitempty" jsonschema:"reuse an attachment from this email in the same account with attachment_id"`
	AttachmentID string  `json:"attachment_id,omitempty" jsonschema:"attachment ID from get_email for email_id"`
}

type preparedAttachment struct {
	name, mediaType string
	data            []byte
	blob            jmap.ID
	size            uint64
	source          string
}

const maxAttachmentBytes = 50 << 20

var errAttachmentSize = errors.New("attachment uploads exceed 50 MiB")

func (s *Server) prepareAttachments(ctx context.Context, m *mailContext, inputs []attachmentInput) ([]preparedAttachment, error) {
	var out []preparedAttachment
	remaining := maxAttachmentBytes
	for _, in := range inputs {
		count := 0
		for _, given := range []bool{in.Text != nil, in.Base64 != nil, in.Path != "", in.EmailID != "" || in.AttachmentID != ""} {
			if given {
				count++
			}
		}
		if count != 1 {
			return nil, errors.New("supply exactly one attachment source: text, base64, path or email_id with attachment_id")
		}
		a := preparedAttachment{name: in.Name, mediaType: in.Type}
		var err error
		switch {
		case in.EmailID != "" || in.AttachmentID != "":
			att, err := m.attachment(ctx, in.EmailID, in.AttachmentID)
			if err != nil {
				return nil, err
			}
			a.blob, a.size = jmap.ID(att.ID), att.Size
			a.source = fmt.Sprintf("from email %q, part %q", in.EmailID, in.AttachmentID)
			if a.name == "" {
				a.name = att.Name
				if a.name == "" {
					a.name = "attachment"
				}
			}
			if a.mediaType == "" {
				a.mediaType = att.Type
			}
		case in.Path != "":
			if s.opts.Mode != "stdio" || s.opts.AttachmentRoot == nil {
				return nil, errors.New("file paths require stdio with --attachment-dir; use text or base64 instead")
			}
			a.data, err = readAttachment(s.opts.AttachmentRoot, in.Path, remaining)
			if err != nil {
				return nil, err
			}
			a.source = fmt.Sprintf("file %q", in.Path)
			if a.name == "" {
				a.name = filepath.Base(in.Path)
			}
		case in.Base64 != nil:
			if len(*in.Base64) > base64.StdEncoding.EncodedLen(remaining) {
				return nil, errAttachmentSize
			}
			a.data, err = base64.StdEncoding.DecodeString(*in.Base64)
			if err != nil {
				return nil, fmt.Errorf("attachment %s: invalid base64: %w", a.name, err)
			}
		case in.Text != nil:
			if len(*in.Text) > remaining {
				return nil, errAttachmentSize
			}
			a.data = []byte(*in.Text)
		}
		if a.blob == "" {
			remaining -= len(a.data)
			if remaining < 0 {
				return nil, errAttachmentSize
			}
			a.size = uint64(len(a.data))
		}
		if strings.TrimSpace(a.name) == "" || strings.ContainsAny(a.name, "\x00\r\n") {
			return nil, errors.New("a valid attachment name is required")
		}
		if a.mediaType == "" {
			a.mediaType = mime.TypeByExtension(filepath.Ext(a.name))
		}
		if a.mediaType == "" {
			a.mediaType = "application/octet-stream"
			if in.Text != nil {
				a.mediaType = "text/plain; charset=utf-8"
			}
		}
		if mt, _, err := mime.ParseMediaType(a.mediaType); err != nil || !strings.Contains(mt, "/") {
			return nil, fmt.Errorf("invalid attachment type %q", a.mediaType)
		}
		out = append(out, a)
	}
	return out, nil
}

func readAttachment(root *os.Root, path string, limit int) ([]byte, error) {
	if !filepath.IsLocal(path) {
		return nil, errors.New("attachment path must be relative to --attachment-dir")
	}
	info, err := root.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("attachment must be a regular file")
	}
	if info.Size() > int64(limit) {
		return nil, errAttachmentSize
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, int64(limit)+1))
}

func (a *preparedAttachment) summary() string {
	source := a.source
	if a.blob == "" {
		hash := sha256.Sum256(a.data)
		source += fmt.Sprintf(" sha256:%x", hash[:8])
	}
	return fmt.Sprintf("%q (%d bytes, %s, %s)", a.name, a.size, a.mediaType, strings.TrimSpace(source))
}

func (a *preparedAttachment) part(ctx context.Context, m *mailContext) (*email.BodyPart, error) {
	id := a.blob
	if id == "" {
		up, err := m.c.Upload(ctx, m.id, a.mediaType, bytes.NewReader(a.data))
		if err != nil {
			return nil, fmt.Errorf("uploading %s: %w", a.name, err)
		}
		if up.ID == "" {
			return nil, fmt.Errorf("uploading %s: missing blob ID", a.name)
		}
		id = up.ID
	}
	mt, _, _ := mime.ParseMediaType(a.mediaType)
	return &email.BodyPart{BlobID: id, Type: mt, Name: a.name, Disposition: "attachment"}, nil
}
