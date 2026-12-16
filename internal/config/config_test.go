package config

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseFlagsAfterArguments(t *testing.T) {
	dir := t.TempDir()
	c, err := Parse([]string{"client", "add", "alice@example.com", "--client-id", "webui", "--data-dir", dir}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.Command != "client" || !slices.Equal(c.Args, []string{"add", "alice@example.com"}) || c.ClientID != "webui" || c.DataDir != dir {
		t.Fatalf("%+v", c)
	}
}

func TestStaticToken(t *testing.T) {
	const url = "https://mail.example.test/jmap/session"
	writeToken := func(t *testing.T, mode os.FileMode, content string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("from the environment", func(t *testing.T) {
		t.Setenv(EnvPrefix+"TOKEN", " API_abc\n")
		c, err := Parse([]string{"stdio", "--session-url", url}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if c.Token != "API_abc" || c.SessionURL != url {
			t.Fatalf("%+v", c)
		}
	})

	t.Run("from a file", func(t *testing.T) {
		t.Setenv(EnvPrefix+"SESSION_URL", url)
		c, err := Parse([]string{"--token-file", writeToken(t, 0o600, "API_file\n")}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if c.Token != "API_file" || c.SessionURL != url {
			t.Fatalf("%+v", c)
		}
	})

	for name, tc := range map[string]struct {
		env  string
		args []string
		want string
	}{
		"token without session url":        {env: "API_x", args: []string{"stdio"}, want: "go together"},
		"session url without token":        {args: []string{"stdio", "--session-url", url}, want: "go together"},
		"two token sources":                {env: "API_x", args: []string{"--token-file", "unopened", "--session-url", url}, want: "once"},
		"static token with serve":          {env: "API_x", args: []string{"serve", "--session-url", url}, want: "local mode"},
		"token is not a flag":              {args: []string{"--token", "dummy"}, want: "not defined"},
		"dev token flag removed":           {args: []string{"--dev-token", "dummy"}, want: "not defined"},
		"dev session url flag removed":     {args: []string{"--dev-session-url", url}, want: "not defined"},
		"token file readable by the group": {args: []string{"--session-url", url, "--token-file", "MODE640"}, want: "readable by others"},
		"empty token file":                 {args: []string{"--session-url", url, "--token-file", "EMPTY"}, want: "empty"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.env != "" {
				t.Setenv(EnvPrefix+"TOKEN", tc.env)
			}
			args := slices.Clone(tc.args)
			for i, a := range args {
				switch a {
				case "MODE640":
					args[i] = writeToken(t, 0o640, "API_z")
				case "EMPTY":
					args[i] = writeToken(t, 0o600, " \n")
				}
			}
			_, err := Parse(args, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestStatelessFlag(t *testing.T) {
	t.Run("disabled by default", func(t *testing.T) {
		t.Setenv(EnvPrefix+"STATELESS", "false")
		cfg, err := Parse([]string{"serve"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Stateless {
			t.Fatal("Stateless = true, want false by default")
		}
	})

	t.Run("enabled by flag", func(t *testing.T) {
		cfg, err := Parse([]string{"serve", "--stateless"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.Stateless {
			t.Fatal("Stateless = false, want true")
		}
	})

	t.Run("enabled by environment", func(t *testing.T) {
		t.Setenv(EnvPrefix+"STATELESS", "true")
		cfg, err := Parse([]string{"serve"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.Stateless {
			t.Fatal("Stateless = false, want true from environment")
		}
	})
}

func TestReadOnlyFlag(t *testing.T) {
	t.Setenv(EnvPrefix+"READ_ONLY", "false")
	if cfg, err := Parse([]string{"serve"}, io.Discard); err != nil || cfg.ReadOnly {
		t.Fatalf("read-only by default: %v %+v", err, cfg)
	}
	if cfg, err := Parse([]string{"serve", "--read-only"}, io.Discard); err != nil || !cfg.ReadOnly {
		t.Fatalf("flag: %v %+v", err, cfg)
	}
	t.Setenv(EnvPrefix+"READ_ONLY", "true")
	if cfg, err := Parse([]string{"serve"}, io.Discard); err != nil || !cfg.ReadOnly {
		t.Fatalf("environment: %v %+v", err, cfg)
	}
}

func TestNameFlag(t *testing.T) {
	t.Run("empty by default", func(t *testing.T) {
		t.Setenv(EnvPrefix+"NAME", "") // restored after the test
		os.Unsetenv(EnvPrefix + "NAME")
		cfg, err := Parse([]string{"serve"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Name != "" {
			t.Fatalf("Name = %q, want empty by default", cfg.Name)
		}
	})

	t.Run("set by flag", func(t *testing.T) {
		cfg, err := Parse([]string{"serve", "--name", "Mail archive"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Name != "Mail archive" {
			t.Fatalf("Name = %q, want %q", cfg.Name, "Mail archive")
		}
	})

	t.Run("set by environment", func(t *testing.T) {
		t.Setenv(EnvPrefix+"NAME", "Mail archive")
		cfg, err := Parse([]string{"serve"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Name != "Mail archive" {
			t.Fatalf("Name = %q, want %q from environment", cfg.Name, "Mail archive")
		}
	})
}

func TestResourceURL(t *testing.T) {
	for _, name := range []string{"PUBLIC_URL", "RESOURCE_URL", "DEV_ALLOW_HTTP"} {
		t.Setenv(EnvPrefix+name, "") // restored after the test
	}
	const public = "https://h.example/mcp"
	tests := []struct {
		name    string
		args    []string
		wantErr string // "" when the configuration is valid
	}{
		{"unset", nil, ""},
		{"same as public URL", []string{"--public-url", public, "--resource-url", public}, ""},
		{"other path", []string{"--public-url", "https://h.example", "--resource-url", "https://h.example/api/mcp"}, ""},
		{"without public URL", []string{"--resource-url", public}, "requires --public-url"},
		{"http", []string{"--public-url", "http://h.example", "--resource-url", "http://h.example/mcp"}, "https URL"},
		{"http allowed for development", []string{"--dev-allow-http", "--public-url", "http://h.example", "--resource-url", "http://h.example/mcp"}, ""},
		{"relative", []string{"--public-url", public, "--resource-url", "/mcp"}, "https URL"},
		{"other host", []string{"--public-url", public, "--resource-url", "https://other.example/mcp"}, "same scheme and host"},
		{"other scheme", []string{"--dev-allow-http", "--public-url", public, "--resource-url", "http://h.example/mcp"}, "same scheme and host"},
		{"query", []string{"--public-url", public, "--resource-url", public + "?a=b"}, "query or fragment"},
		{"fragment", []string{"--public-url", public, "--resource-url", public + "#a"}, "query or fragment"},
		{"bare question mark", []string{"--public-url", public, "--resource-url", public + "?"}, "query or fragment"},
		{"bare fragment", []string{"--public-url", public, "--resource-url", public + "#"}, "query or fragment"},
		{"trailing slash", []string{"--public-url", public, "--resource-url", public + "/"}, "trailing slash"},
		{"root with trailing slash", []string{"--public-url", "https://h.example", "--resource-url", "https://h.example/"}, "trailing slash"},
		{"open brace", []string{"--public-url", public, "--resource-url", "https://h.example/{mcp"}, "{, } or *"},
		{"close brace", []string{"--public-url", public, "--resource-url", "https://h.example/mcp}"}, "{, } or *"},
		{"asterisk", []string{"--public-url", public, "--resource-url", "https://h.example/*"}, "{, } or *"},
		{"userinfo", []string{"--public-url", public, "--resource-url", "https://u@h.example/mcp"}, "without userinfo"},
		{"port", []string{"--public-url", "https://h.example:8443/mcp", "--resource-url", "https://h.example:8443/mcp"}, ""},
		{"other port", []string{"--public-url", "https://h.example:8443/mcp", "--resource-url", "https://h.example/mcp"}, "same scheme and host"},
		{"public URL with a trailing slash", []string{"--public-url", "https://h.example/", "--resource-url", public}, ""},
		{"uppercase scheme", []string{"--public-url", public, "--resource-url", "HTTPS://h.example/mcp"}, "canonical form"},
		{"uppercase host", []string{"--public-url", "https://H.example", "--resource-url", "https://H.example/mcp"}, "canonical form"},
		{"space", []string{"--public-url", public, "--resource-url", "https://h.example/my mcp"}, "canonical form"},
		{"encoded slash", []string{"--public-url", public, "--resource-url", "https://h.example/a%2Fmcp"}, "canonical form"},
		{"dot segment", []string{"--public-url", public, "--resource-url", "https://h.example/a/../mcp"}, ". or .. segments"},
		{"empty segment", []string{"--public-url", public, "--resource-url", "https://h.example//mcp"}, ". or .. segments"},
		{"public URL pattern", []string{"--public-url", "https://h.example/{auth", "--resource-url", public}, "--public-url path must not contain {, } or *"},
		{"public URL userinfo", []string{"--public-url", "https://u@h.example/mcp", "--resource-url", public}, "--public-url must be an absolute URL"},
		{"public URL query", []string{"--public-url", public + "?a=b", "--resource-url", public}, "--public-url must not contain a query"},
		{"public URL without scheme", []string{"--public-url", "h.example/mail", "--resource-url", public}, "--public-url must be an https URL"},
		{"public URL dot segment", []string{"--public-url", "https://h.example/a/..", "--resource-url", public}, "--public-url path must not contain"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(append([]string{"serve", "--data-dir", t.TempDir()}, tc.args...), io.Discard)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestResourceURLEnvironment(t *testing.T) {
	t.Setenv(EnvPrefix+"PUBLIC_URL", "https://h.example/mcp")
	t.Setenv(EnvPrefix+"RESOURCE_URL", "https://h.example/api/mcp")
	cfg, err := Parse([]string{"serve", "--data-dir", t.TempDir()}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ResourceURL != "https://h.example/api/mcp" {
		t.Fatalf("ResourceURL = %q", cfg.ResourceURL)
	}
	t.Setenv(EnvPrefix+"RESOURCE_URL", "https://h.example/mcp/")
	if _, err := Parse([]string{"serve", "--data-dir", t.TempDir()}, io.Discard); err == nil {
		t.Fatal("trailing slash from the environment was accepted")
	}
}

func TestClientHTTPFlags(t *testing.T) {
	t.Run("flags", func(t *testing.T) {
		c, err := Parse([]string{"client", "add", "--http", "alice@example.com", "--public-url", "https://mcp.example.com"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if !c.ClientHTTP || c.PublicURL != "https://mcp.example.com" {
			t.Fatalf("%+v", c)
		}
	})

	t.Run("environment", func(t *testing.T) {
		t.Setenv(EnvPrefix+"HTTP", "true")
		t.Setenv(EnvPrefix+"CLIENT_SECRET", "s3cret")
		c, err := Parse([]string{"client", "add", "alice@example.com"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if !c.ClientHTTP || c.ClientSecret != "s3cret" {
			t.Fatalf("%+v", c)
		}
	})

	t.Run("local mode by default", func(t *testing.T) {
		c, err := Parse([]string{"client", "add", "alice@example.com"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if c.ClientHTTP {
			t.Fatal("ClientHTTP = true, want false by default")
		}
	})
}
