// Package config parses the optional deployment settings.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kOlapsis/jmap-mcp/internal/netguard"
)

// Config holds deployment settings; every field has a working default.
type Config struct {
	Command       string
	DataDir       string
	AttachmentDir string
	Listen        string
	PublicURL     string
	ResourceURL   string
	Name          string
	LogLevel      slog.Level
	EnableSend    bool
	ReadOnly      bool
	Stateless     bool
	// AllowedRedirects limits the redirect hosts of OAuth clients of serve; empty allows any.
	AllowedRedirects []string
	Net              netguard.Options

	Args            []string
	ClientID        string
	ClientSecret    string
	ClientAuth      string
	ClientHTTP      bool
	ClientCalendars bool
	ClientContacts  bool

	// Token is a static bearer credential (an API key or a long-lived access token) for the local mode.
	Token string
	// SessionURL is the token's JMAP session URL, or an email address to discover it from.
	// Without a token, it pins the bridge to that one server.
	SessionURL string
	// Pin is SessionURL parsed when it pins the bridge, nil otherwise.
	Pin *url.URL
}

// EnvPrefix prefixes the environment variable form of every flag.
const EnvPrefix = "JMAP_MCP_"

// Parse reads flags, falling back to JMAP_MCP_* environment variables.
func Parse(args []string, stderr io.Writer) (*Config, error) {
	c := &Config{}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		c.Command, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("jmap-mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var level, resolve, tokenFile, redirects string
	str := func(p *string, name, def, usage string) { fs.StringVar(p, name, env(name, def), usage) }
	boolean := func(p *bool, name, usage string) {
		v, _ := strconv.ParseBool(env(name, "false"))
		fs.BoolVar(p, name, v, usage)
	}
	str(&c.DataDir, "data-dir", "", "data directory (default: $XDG_CONFIG_HOME/jmap-mcp or OS equivalent)")
	str(&c.AttachmentDir, "attachment-dir", "", "stdio only: allow attaching files relative to this directory")
	str(&c.Listen, "listen", ":8080", "HTTP listen address of serve (default :8080)")
	str(&c.PublicURL, "public-url", "", "public base URL of the bridge (default: derived from X-Forwarded-* headers)")
	str(&c.Name, "name", "", "display name shown by MCP clients for this server")
	str(&c.ResourceURL, "resource-url", "", "public URL of the MCP endpoint, on the origin of --public-url (default: <public URL>/mcp)")
	str(&level, "log-level", "info", "log level: debug, info (default), warn, error")
	boolean(&c.EnableSend, "enable-send", "allow sending email with user approval per message or sender")
	boolean(&c.ReadOnly, "read-only", "allow only reading mail, calendars and contacts")
	str(&redirects, "allowed-redirects", "", "serve: comma-separated host names whose https redirect URIs OAuth clients may use (e.g. claude.ai,chatgpt.com), plus loopback for local apps; empty allows any")
	boolean(&c.Stateless, "stateless", "use stateless Streamable HTTP for MCP requests (serve)")
	boolean(&c.Net.AllowPrivate, "allow-private-networks", "allow mail servers on private or loopback addresses (disables part of the SSRF protection)")
	boolean(&c.Net.AllowHTTP, "dev-allow-http", "development only: accept plain http mail servers")
	boolean(&c.Net.InsecureTLS, "dev-insecure-tls", "development only: skip TLS certificate verification")
	str(&resolve, "dev-resolve", "", "development only: comma-separated host:port=ip:port overrides")
	str(&c.ClientID, "client-id", "", "client add: client ID declared at the authorization server")
	str(&c.ClientSecret, "client-secret", "", "client add: client secret, empty for a public client")
	str(&c.ClientAuth, "auth-method", "", "client add: none (default without secret), client_secret_basic (default with a secret) or client_secret_post")
	boolean(&c.ClientHTTP, "http", "client add: declare the client for the HTTP mode (serve), with the redirect address <public-url>/callback")
	boolean(&c.ClientCalendars, "client-calendars", "client add: the OAuth client is registered for calendars")
	boolean(&c.ClientContacts, "client-contacts", "client add: the OAuth client is registered for contacts")
	str(&c.SessionURL, "session-url", "", "the only JMAP session URL to connect to (skips discovery, refuses other servers); with a static token, also an email address to discover it from")
	str(&tokenFile, "token-file", "", "stdio with a static token: file holding the bearer token (an API key); "+EnvPrefix+"TOKEN passes it directly")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: jmap-mcp [stdio|serve|client add|admin-token|healthcheck|version] [flags]\n\n  stdio         MCP server on standard input and output (default)\n  serve         MCP server over HTTP with OAuth\n  client add <email or JMAP session URL> --client-id ID\n                declare a static OAuth client for the local mode,\n                or for the HTTP mode with --http --public-url URL\n  admin-token   print the token of the /admin page\n  healthcheck   exit 0 when the local HTTP server answers /healthz\n\nFlags (also read from %s<FLAG_NAME>):\n", EnvPrefix)
		fs.VisitAll(func(f *flag.Flag) {
			if !strings.HasPrefix(f.Name, "dev-") {
				fmt.Fprintf(stderr, "  --%s\n    \t%s\n", f.Name, f.Usage)
			}
		})
	}
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			break
		}
		c.Args, args = append(c.Args, fs.Arg(0)), fs.Args()[1:]
	}
	if err := c.LogLevel.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("invalid log level %q", level)
	}
	for _, h := range strings.Split(redirects, ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			if strings.ContainsAny(h, "/:@ ") {
				return nil, fmt.Errorf("invalid allowed redirect host %q: give a host name such as claude.ai, or loopback", h)
			}
			c.AllowedRedirects = append(c.AllowedRedirects, h)
		}
	}
	if resolve != "" {
		c.Net.Resolve = map[string]string{}
		for _, kv := range strings.Split(resolve, ",") {
			from, to, ok := strings.Cut(strings.TrimSpace(kv), "=")
			if !ok {
				return nil, fmt.Errorf("invalid --dev-resolve entry %q", kv)
			}
			c.Net.Resolve[from] = to
		}
	}
	if c.AttachmentDir != "" && c.Command != "" && c.Command != "stdio" {
		return nil, errors.New("--attachment-dir only works in local mode (stdio)")
	}
	if err := c.staticToken(tokenFile); err != nil {
		return nil, err
	}
	if err := c.validateResourceURL(); err != nil {
		return nil, err
	}
	if err := c.checkSessionURL(); err != nil {
		return nil, err
	}
	if c.DataDir == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return nil, fmt.Errorf("no data directory: pass --data-dir (%w)", err)
		}
		c.DataDir = filepath.Join(dir, "jmap-mcp")
	}
	return c, nil
}

// staticToken settles the static credential of the local mode. The token itself is never a flag,
// so that it does not show up in the process list: it comes from JMAP_MCP_TOKEN or a file.
func (c *Config) staticToken(tokenFile string) error {
	envToken := strings.TrimSpace(os.Getenv(EnvPrefix + "TOKEN"))
	if tokenFile == "" && envToken == "" {
		return nil
	}
	if c.Command != "" && c.Command != "stdio" {
		return fmt.Errorf("a static token only works in the local mode (stdio), not with %q", c.Command)
	}
	if tokenFile != "" && envToken != "" {
		return errors.New("give the token once: " + EnvPrefix + "TOKEN or --token-file")
	}
	if c.SessionURL == "" {
		return errors.New("a static token needs --session-url")
	}
	c.Token = envToken
	if tokenFile != "" {
		t, err := readTokenFile(tokenFile)
		if err != nil {
			return err
		}
		c.Token = t
	}
	return nil
}

// checkSessionURL accepts an absolute https URL (http with --dev-allow-http, but not with a static token) without
// credentials, query or fragment, whose host is plain ASCII, and an email address only with a static token.
// A URL without a token pins the bridge to it, and its host may be on a private network,
// so --allow-private-networks, which would lift the guard for every host, is refused then.
func (c *Config) checkSessionURL() error {
	hasToken := c.Token != ""
	switch {
	case c.SessionURL == "":
		return nil
	case !strings.Contains(c.SessionURL, "://"):
		if hasToken {
			return nil
		}
		return fmt.Errorf("invalid --session-url %q: an email address needs a static token; pin the bridge with the JMAP session URL", c.SessionURL)
	case c.Net.AllowPrivate && !hasToken:
		return errors.New("--session-url and --allow-private-networks are mutually exclusive: the session URL's host is already allowed to be on a private network")
	}
	u, err := url.Parse(c.SessionURL)
	switch {
	case err != nil, u.Hostname() == "", u.Scheme != "https" && (u.Scheme != "http" || !c.Net.AllowHTTP || hasToken):
		return fmt.Errorf("invalid --session-url %q: want an absolute https URL", c.SessionURL)
	case u.User != nil, u.RawQuery != "", u.ForceQuery, u.Fragment != "", strings.Contains(c.SessionURL, "#"):
		return fmt.Errorf("invalid --session-url %q: no user info, query or fragment allowed", c.SessionURL)
	case strings.ContainsFunc(u.Hostname(), func(r rune) bool { return r >= 0x80 }), strings.HasSuffix(u.Hostname(), "."):
		return fmt.Errorf("invalid --session-url %q: give the host name in its ASCII (punycode) form, without a trailing dot", c.SessionURL)
	}
	if !hasToken {
		c.Pin = u
	}
	return nil
}

// readTokenFile reads a token that only its owner may read, as ssh does for private keys.
func readTokenFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("token file %s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("token file %s is readable by others (mode %04o); chmod 600 it", path, fi.Mode().Perm())
	}
	const maxTokenFile = 64 << 10
	b, err := io.ReadAll(io.LimitReader(f, maxTokenFile+1))
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	if len(b) > maxTokenFile {
		return "", fmt.Errorf("token file %s exceeds %d bytes", path, maxTokenFile)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}
	return t, nil
}

func env(flagName, def string) string {
	if v, ok := os.LookupEnv(EnvPrefix + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))); ok {
		return v
	}
	return def
}

// validateResourceURL checks --resource-url and, when it is set, --public-url: both paths become router
// patterns, so both must be canonical absolute URLs, and they must share an origin.
func (c *Config) validateResourceURL() error {
	if c.ResourceURL == "" {
		return nil
	}
	if c.PublicURL == "" {
		return errors.New("--resource-url requires --public-url")
	}
	res, err := c.routableURL("--resource-url", c.ResourceURL)
	if err != nil {
		return err
	}
	if strings.HasSuffix(res.Path, "/") {
		return errors.New("--resource-url must not end with a slash: drop the trailing slash")
	}
	pub, err := c.routableURL("--public-url", c.PublicURL)
	if err != nil {
		return err
	}
	if pub.Scheme != res.Scheme || pub.Host != res.Host {
		return errors.New("--resource-url must have the same scheme and host as --public-url")
	}
	return nil
}

// routableURL parses the URL given to flag and checks that its path can be registered as a route.
func (c *Config) routableURL(flag, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", flag, err)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !c.Net.AllowHTTP) {
		return nil, fmt.Errorf("%s must be an https URL", flag)
	}
	if u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("%s must be an absolute URL without userinfo", flag)
	}
	// url.Parse drops an empty query or fragment, so check the raw string for them.
	if strings.ContainsAny(raw, "?#") {
		return nil, fmt.Errorf("%s must not contain a query or fragment", flag)
	}
	if strings.ContainsAny(u.Path, "{}*") {
		return nil, fmt.Errorf("%s path must not contain {, } or *", flag)
	}
	// Tokens are bound to the URL as written and the router matches the path as written, so allow one spelling only.
	if strings.Contains(raw, "%") || u.String() != raw || u.Host != strings.ToLower(u.Host) {
		return nil, fmt.Errorf("%s must be written in canonical form: lowercase scheme and host, no percent-encoding or characters that need it", flag)
	}
	if p := strings.TrimSuffix(u.Path, "/"); strings.Contains(u.Path, "//") || p != "" && path.Clean(p) != p {
		return nil, fmt.Errorf("%s path must not contain empty, . or .. segments", flag)
	}
	return u, nil
}
