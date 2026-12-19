// Package stdio runs the MCP server for a local client over standard input and output.
package stdio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mikluko/jmap"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kOlapsis/jmap-mcp/internal/config"
	"github.com/kOlapsis/jmap-mcp/internal/jmapc"
	"github.com/kOlapsis/jmap-mcp/internal/mailview"
	"github.com/kOlapsis/jmap-mcp/internal/store"
	"github.com/kOlapsis/jmap-mcp/internal/tools"
)

const maxAttachmentFile = 200 << 20

// Run serves MCP on stdin/stdout until ctx ends or the client disconnects.
func Run(ctx context.Context, cfg *config.Config, version string, log *slog.Logger) error {
	b := &backend{cfg: cfg, log: log}
	var connector tools.Connector
	var pinned string
	var permissions tools.SenderPermissions
	if cfg.Token != "" {
		acct, err := staticAccount(ctx, cfg, net.DefaultResolver)
		if err != nil {
			return err
		}
		log.Info("static token account", "account", acct.Email)
		b.accounts = []*tools.Account{acct}
		if cfg.EnableSend && !cfg.ReadOnly {
			key, _, err := store.MasterKey(cfg.DataDir, true)
			if err != nil {
				return err
			}
			st, err := store.Open(cfg.DataDir, key)
			if err != nil {
				return err
			}
			defer st.Close()
			permissions = st
		}
	} else {
		mgr, err := newManager(cfg, log)
		if err != nil {
			return err
		}
		defer mgr.Close()
		b.mgr = mgr
		connector, pinned = mgr, mgr.env.PinnedHost()
		permissions = mgr.st
	}
	var root *os.Root
	if cfg.AttachmentDir != "" && !cfg.ReadOnly {
		var err error
		root, err = os.OpenRoot(cfg.AttachmentDir)
		if err != nil {
			return fmt.Errorf("opening --attachment-dir: %w", err)
		}
		defer root.Close()
	}
	srv := tools.New(tools.Options{Permissions: permissions, AttachmentRoot: root, Backend: b, Connector: connector, PinnedServer: pinned, SendEnabled: cfg.EnableSend, ReadOnly: cfg.ReadOnly, Mode: "stdio", Version: version, Title: cfg.Name, Logger: log})
	if b.mgr != nil {
		b.mgr.onChange = func() { srv.Sync(context.WithoutCancel(ctx)) }
	}
	srv.Sync(ctx)
	defer b.cleanup()
	return srv.Run(ctx, &mcp.StdioTransport{})
}

// staticAccount builds the single account of a static token. It opens the JMAP session at start,
// so that a wrong token or URL fails loudly, and names the account after the session's username.
func staticAccount(ctx context.Context, cfg *config.Config, r jmapc.Resolver) (*tools.Account, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	sessionURL := cfg.SessionURL
	if !strings.Contains(sessionURL, "://") {
		u, err := jmapc.DiscoverSession(ctx, cfg.Net.Client(30*time.Second), r, sessionURL)
		if err != nil {
			return nil, err
		}
		sessionURL = u
	}
	origin, err := url.Parse(sessionURL)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil {
		return nil, errors.New("a static token requires an HTTPS session URL without user info")
	}
	n := cfg.Net
	if sessionURL == cfg.SessionURL {
		// The operator named this host, so it may be on a private network, as for a pinned bridge.
		n = n.WithPrivateHost(origin.Hostname())
	}
	hc := n.Client(60 * time.Second)
	hc.Transport = &staticTransport{base: hc.Transport, origin: origin, token: cfg.Token}
	c := &jmapc.Client{HTTP: hc, SessionURL: sessionURL}
	s, err := c.Session(ctx)
	if err != nil {
		var he *jmapc.HTTPError
		if errors.Is(err, jmapc.ErrUnauthorized) {
			return nil, fmt.Errorf("JMAP session %s: the mail server rejected the token (HTTP 401); check that it is current", sessionURL)
		}
		if errors.As(err, &he) && he.Status == http.StatusForbidden {
			return nil, fmt.Errorf("JMAP session %s: the mail server denied session access; check the sign-in permission (\"authenticate\" on Stalwart)", sessionURL)
		}
		if he != nil {
			return nil, fmt.Errorf("JMAP session %s: HTTP %d", sessionURL, he.Status)
		}
		return nil, fmt.Errorf("JMAP session %s: %w", sessionURL, err)
	}
	name := s.Username
	if name == "" {
		name = "token"
	}
	return &tools.Account{Email: name, Client: c, Default: true}, nil
}

// staticTransport checks all requests, including redirects and session-advertised endpoints.
type staticTransport struct {
	base   http.RoundTripper
	origin *url.URL
	token  string
}

func (t *staticTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		return "443"
	}
	if req.URL.Scheme != "https" || req.URL.User != nil ||
		!strings.EqualFold(req.URL.Hostname(), t.origin.Hostname()) || port(req.URL) != port(t.origin) {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, errors.New("static token request blocked: endpoint is outside the JMAP session origin")
	}
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(r)
}

type backend struct {
	cfg      *config.Config
	log      *slog.Logger
	mgr      *manager
	accounts []*tools.Account

	mu     sync.Mutex
	tmpDir string
}

func (b *backend) Accounts(ctx context.Context) ([]*tools.Account, error) {
	if b.mgr != nil {
		return b.mgr.Accounts(ctx)
	}
	return b.accounts, nil
}

func (b *backend) SetDefault(ctx context.Context, email string) error {
	if b.mgr != nil {
		return b.mgr.SetDefault(ctx, email)
	}
	return fmt.Errorf("unknown account %q", email)
}

// AttachmentLink saves the attachment in a private temporary directory and returns its path.
func (b *backend) AttachmentLink(ctx context.Context, _ *mcp.CallToolRequest, acct *tools.Account, accountID jmap.ID, att mailview.Attachment) (string, error) {
	b.mu.Lock()
	if b.tmpDir == "" {
		dir, err := os.MkdirTemp("", "jmap-mcp-")
		if err != nil {
			b.mu.Unlock()
			return "", err
		}
		b.tmpDir = dir
	}
	dir := b.tmpDir
	b.mu.Unlock()

	sum := sha256.Sum256([]byte(acct.Email + "\x00" + att.ID))
	path := filepath.Join(dir, hex.EncodeToString(sum[:6])+"-"+safeName(att.Name))
	body, err := acct.Client.Download(ctx, accountID, jmap.ID(att.ID), att.Name, att.Type)
	if err != nil {
		return "", err
	}
	defer body.Close()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	n, err := io.Copy(f, io.LimitReader(body, maxAttachmentFile+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxAttachmentFile {
		err = fmt.Errorf("attachment larger than %d bytes", maxAttachmentFile)
	}
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func (b *backend) cleanup() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tmpDir != "" {
		_ = os.RemoveAll(b.tmpDir)
	}
}

func safeName(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, name)
	if name == "" || name == "." || name == ".." {
		return "attachment"
	}
	if len(name) > 120 {
		ext := filepath.Ext(name)
		if len(ext) > 20 {
			ext = ""
		}
		name = strings.ToValidUTF8(name[:120-len(ext)], "") + ext
	}
	return name
}
