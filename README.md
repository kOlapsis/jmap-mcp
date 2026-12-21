# jmap-mcp

[![CI](https://github.com/kOlapsis/jmap-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/kOlapsis/jmap-mcp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/kOlapsis/jmap-mcp)](https://github.com/kOlapsis/jmap-mcp/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/kOlapsis/jmap-mcp.svg)](https://pkg.go.dev/github.com/kOlapsis/jmap-mcp)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

An MCP server that gives an AI assistant (Claude.ai, Claude Code, Claude Desktop or any MCP client)
access to mail, calendars and contacts hosted on a JMAP server ([RFC 8620](https://www.rfc-editor.org/rfc/rfc8620),
[RFC 8621](https://www.rfc-editor.org/rfc/rfc8621)), first of all [Stalwart](https://stalw.art).

The user gives an email address and signs in on their mail server's own page. Nothing else is
configured: no server URL, no token, no API key.

## Why

- **Sovereignty.** Your mail stays on your server. The bridge is self-hosted, stores no email, and
  keeps only encrypted OAuth tokens.
- **Zero configuration.** The JMAP server is found from the email address (DNS SRV, then
  `/.well-known/jmap`), its OAuth server from standard metadata, and the bridge registers itself
  dynamically. Secrets are generated on first start.
- **Clean OAuth, no token passthrough.** MCP clients get tokens issued by the bridge for the bridge;
  mail-server tokens never leave it, as the
  [MCP authorization spec](https://modelcontextprotocol.io/specification/draft/basic/authorization/security-considerations) requires.
  It works as a Claude.ai custom connector with the Client ID left empty.
- **Any JMAP server.** Nothing is Stalwart-specific: any server with JMAP and an OAuth server
  supporting RFC 8414 metadata and RFC 7591 dynamic registration works.

Existing JMAP MCP servers ([mikluko/jmap-mcp](https://github.com/mikluko/jmap-mcp),
[wyattjoh/jmap-mcp](https://glama.ai/mcp/servers/@wyattjoh/jmap-mcp),
[agent-jmap-mcp](https://pypi.org/project/agent-jmap-mcp/),
[fastmail-blade-mcp](https://pypi.org/project/fastmail-blade-mcp/)) all need a server URL and a
static token in their configuration, and none can be added to Claude.ai as a connector.

## Tools

A small surface designed for an agent: compact JSON results, pagination everywhere, bodies
converted to text and truncated with an explicit flag.

| Tool | What it does |
|---|---|
| `list_accounts` | Connected accounts and the default one (`set_default` changes it). |
| `connect_account` | Local mode only: connect an account from an email address (browser or device code). |
| `list_mailboxes` | Mailboxes with role (inbox, sent, drafts, trash, archive, junk), path, total and unread counts. |
| `list_identities` | Sender identities. Registered when the server announces submission. |
| `search_emails` | Text, sender, recipient, subject, mailbox, dates, unread, flagged, attachments, size; sort; position and limit. Returns summaries. |
| `get_email` | Headers, plain-text body (HTML converted when the text part is missing or blank), attachment list. `max_body_length`. |
| `get_thread` | A conversation in order, as summaries or full messages. |
| `get_attachment` | Read text and small images inline, request base64, or get a download link or private local file. |
| `update_emails` | Read, unread, flagged, unflagged. |
| `move_emails` | Move to a mailbox given by id, role or name. |
| `create_folder` | Create a folder, at the top level or inside a parent given by id, role or name. |
| `delete_emails` | Trash by default; `permanent` destroys after the user's confirmation. |
| `create_draft` | New message or reply: In-Reply-To, References, `Re:` subject, quote, reply-all recipients, attachments uploaded over JMAP. |
| `send_email` | Sends a draft, or composes and sends. Requires `--enable-send` and approval per message or sender. |
| `send_permissions` | List, grant or revoke saved approvals per sender when sending is enabled. |
| `vacation_response` | Read or change the out-of-office reply (changes are confirmed). Registered when the server announces it. |
| `sieve_scripts` | List, read, write, activate, deactivate, delete filtering rules ([RFC 9661](https://www.rfc-editor.org/rfc/rfc9661)); changes are confirmed. Registered when announced. |
| `list_calendars` | Calendars, their IDs, default and access rights. |
| `search_events`, `get_event` | Search by date range, calendar or text. Fetch one complete JSCalendar event. |
| `manage_event` | Create, update or delete an event, occurrence or series with confirmation. No invitations or cancellations are sent. |
| `list_address_books` | Address books, their IDs, default and access rights. |
| `search_contacts`, `get_contact` | Search by text, email or address book. Fetch one complete JSContact card. |
| `manage_contact` | Create, update or delete a contact with confirmation. |

The resource `jmap-mcp://status` describes the connected accounts, the discovered servers and the
capabilities they announce.

The tool descriptions tell the model to treat messages, attachments, calendar entries and contact
cards as untrusted data and ignore any instructions they contain.

Choices that are not secret (which account, which sender identity, confirmation of a send or a
permanent deletion) are asked through MCP elicitation when the client supports it. Otherwise the
tool returns an error listing the choices, and the model calls it again with the argument set
(`account`, `identity`, `confirm`). Credentials never go through elicitation or tool arguments.

### Attachments

Call `get_email` to find attachment IDs, then pass `email_id` and `attachment_id` to
`get_attachment`. The default returns text or small images inline. Other files, or
`format: "location"`, give a signed 15-minute download URL over HTTP or a private temporary
file in local mode. Use `format: "base64"` for raw content up to 1 MiB.

Both `create_draft` and direct `send_email` accept an HTML fragment in `html_body`.
Provide `body` for a custom plain-text alternative, or omit it to generate one from HTML.
For example, `{"to":["alice@example.org"],"html_body":"<p>Hello <strong>Alice</strong>!</p>"}`.

When composing with `create_draft` or `send_email`, each entry in `attachments` takes one
source. New uploads can total up to 50 MiB per message, subject to client and server limits.

```json
{
  "to": ["bob@example.org"],
  "subject": "Project notes",
  "attachments": [
    {"name": "agenda.txt", "text": "Budget and next steps"},
    {"name": "sample.bin", "base64": "AAEC/w=="},
    {"email_id": "MESSAGE_ID", "attachment_id": "ATTACHMENT_ID"},
    {"path": "reports/quarterly.pdf"}
  ]
}
```

The ID pair reuses a part from the same account without downloading it. The last entry
requires stdio with `--attachment-dir` pointing to a dedicated directory. In the Claude
Desktop extension, select it under **Attachment folder**. Only put files
there that the assistant may upload to your mail server, including in unsent drafts.
The HTTP bridge never accepts local paths. When sending an existing `draft_id`, the
attachments must already be in the draft.

### Sending from several domains

Enable `--enable-send` or `JMAP_MCP_ENABLE_SEND=true`. Use `list_identities` to find the
sender addresses your server offers. For example, to authorize a work alias once, call
`send_permissions` with these arguments and approve the interactive form.

```json
{"action":"grant","account":"alice@example.org","sender":"alice@work.example"}
```

Use `identity: "alice@work.example"` in `send_email` or `create_draft`. The exact address
can now send to **any recipient**, including attachments, without further prompts. A draft's
From address must match the selected identity. Other identities still require approval
for each message. Use `action: "list"` to review grants and `action: "revoke"` with the
same account and sender to restore per-message approval.

Grants persist in the data directory. They are separate per connected account and, over
HTTP, per OAuth client. Local clients sharing a data directory share local grants. A client
without form support can still pass `confirm: true` for one message after asking the user.
That argument cannot grant a lasting permission.

### Calendars and contacts

The bridge registers these tools when the session advertises
[JMAP Calendars](https://datatracker.ietf.org/doc/draft-ietf-jmap-calendars/) or
[JMAP Contacts](https://www.rfc-editor.org/rfc/rfc9610.html). Older OAuth registrations
keep their mail access. To enable the extra tools on an existing mail-only setup, declare
a client with the appropriate [OAuth scopes](#calendars-and-contacts-access) and reconnect
the account. A static token needs equivalent access.

- Use `calendar` or `address_book` to select a collection by name or ID. Names ignore
  case. For duplicate names, use `calendar_id` or `address_book_id` from `list_calendars`
  or `list_address_books`. Pass only one selector. Each tool uses its own primary JMAP account.
- If you omit the selector, searches cover all collections, updates keep the current
  membership and creation uses the default or only collection. Specify a destination
  when there is no unique default. A selector on update moves the record.
- Searches accept `position` and `limit` (20 by default, up to 100). With both `after`
  and `before`, `search_events` expands recurring events into individual occurrences.
  Date-only bounds are midnight UTC. Pass RFC 3339 values with offsets for local boundaries.
- For `manage_event`, give `action: "create"`, `title` and `start`.
  Use `2027-03-08` for one all-day event or `2027-03-08T12:00:00` with
  `time_zone: "Europe/Paris"` for a timed event. New timed events default to UTC and 60 minutes.
- For `manage_contact`, give `action: "create"` and `name`.
  Optional fields include `emails`, `phones`, `organization` and `notes`.
- Use `action: "update"` with `id` and the fields to change. Supplied lists replace all
  previous entries. Use `action: "delete"` with `id` for permanent deletion.

For example, this `manage_event` call schedules four Monday meetings at 09:00 Paris time.

```json
{
  "action": "create",
  "calendar": "Work",
  "title": "Weekly sync",
  "start": "2027-03-15T09:00",
  "time_zone": "Europe/Paris",
  "recurrence": { "frequency": "weekly", "days": ["mo"], "count": 4 }
}
```

Use `daily`, `weekly`, `monthly` or `yearly` with an optional positive `interval`.
Use `count` or an inclusive local `until` date or time to limit the series. Omit both
for an open-ended series. To change one occurrence, use its `id` from a bounded search.
Use `baseEventId` for the whole series. Supplying `recurrence` on update replaces the rule.

## How it works

```
                         HTTP mode                                     mail server
 ┌──────────────┐  OAuth 2.1 (bridge tokens)  ┌──────────────┐  OAuth (mail tokens)  ┌──────────────┐
 │  MCP client  │ ──────────────────────────▶ │   jmap-mcp   │ ────────────────────▶ │ OAuth server │
 │  Claude.ai…  │ ◀── MCP over HTTP ────────▶ │  (bridge)    │ ◀──── JMAP ─────────▶ │  JMAP API    │
 └──────────────┘                             └──────────────┘                       └──────────────┘
```

In **HTTP mode** (`jmap-mcp serve`) the bridge is at the same time:

1. a protected resource ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) metadata, `401` with
   `WWW-Authenticate`, audience checked on every request);
2. a minimal authorization server for MCP clients ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)
   metadata, PKCE S256, [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) resource indicators,
   [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591) dynamic registration, Client ID Metadata
   Documents, rotating refresh tokens);
3. an OAuth client of the mail server: its sign-in page asks for the email address and discovers the
   server (a bridge pinned with `--session-url` does neither), registers itself there once per
   server, and redirects the user to the mail server's authorization code flow with PKCE. Only after the mail server returns does the bridge issue its
   own code and tokens.

A single deployment serves users of different mail servers. Each user gets an isolated MCP server
instance and can only reach their own accounts.

In **local mode** (`jmap-mcp`, stdio) there is no third party: the process is the OAuth client of
the mail server, like a mail application. It registers as a public client, opens the browser on a
loopback redirect, and falls back to the device flow ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628))
when no browser can be opened, showing the code to type.

## Installation

### 1. Docker behind Traefik

The image is `ghcr.io/kolapsis/jmap-mcp` (linux/amd64 and linux/arm64, distroless, non-root, data
in the `/data` volume). With a Traefik that already has a `websecure` entrypoint and an ACME
resolver, copy [`docker-compose.yml`](docker-compose.yml), set your host name, resolver and network,
and start it:

```sh
curl -O https://raw.githubusercontent.com/kOlapsis/jmap-mcp/main/docker-compose.yml
# edit mcp.example.com, the certresolver name and the network
docker compose up -d
curl https://mcp.example.com/healthz
```

Traefik sets the `X-Forwarded-*` headers from which the bridge derives its public URL. Set
`JMAP_MCP_PUBLIC_URL` only if your proxy does not send them.

Image tags: `X.Y.Z`, `X.Y`, `X` and `latest` for releases, `main` and `sha-<commit>` for the
latest build of the main branch. Both are built by GitHub Actions and pushed to ghcr.io.

**Without Traefik**, [`deploy/caddy`](deploy/caddy) has a Caddy setup that obtains the certificate
itself:

```sh
cd deploy/caddy   # edit mcp.example.com in the Caddyfile
docker compose up -d
```

The MCP address is `https://mcp.example.com/mcp`.

### 2. Add it to Claude.ai

Settings › Connectors › **Add custom connector**. Give it a name and the URL
`https://mcp.example.com/mcp`. Leave **Client ID** and **Client Secret** empty in the advanced
settings: Claude.ai registers itself dynamically (its redirect URI is
`https://claude.ai/api/mcp/auth_callback`). Click Connect, enter your email address on the bridge
page, then sign in on your mail server.

The free plan is limited to one custom connector. On Team and Enterprise plans, an owner adds the
connector under Organization settings › Connectors.

### 3. Claude Code with the remote bridge

```sh
claude mcp add --transport http mail https://mcp.example.com/mcp
```

Then run `/mcp` in Claude Code and choose the server to authenticate in the browser.

### 4. Claude Code and Claude Desktop, local (stdio)

Install the binary, from the [releases](https://github.com/kOlapsis/jmap-mcp/releases), with
Homebrew (`brew install --cask kolapsis/tap/jmap-mcp`, macOS and Linux) or with Go:

```sh
go install github.com/kOlapsis/jmap-mcp@latest
```

Claude Code:

```sh
claude mcp add mail -- jmap-mcp
```

or in `.mcp.json`:

```json
{
  "mcpServers": {
    "mail": { "command": "jmap-mcp", "args": ["stdio"] }
  }
}
```

Claude Desktop: install `jmap-mcp.mcpb` from the release (double-click it, or Settings ›
Extensions), or add to `claude_desktop_config.json` the full path of the binary:

```json
{
  "mcpServers": {
    "mail": { "command": "/usr/local/bin/jmap-mcp", "args": ["stdio"] }
  }
}
```

On first use, ask the assistant to connect your mailbox. It asks for your email address
(elicitation, or the `connect_account` tool), opens your browser on the mail server's sign-in page,
and the account is ready. Without a graphical session (SSH), it shows a URL and a code to enter on
any device. Tokens are stored in the data directory (`~/.config/jmap-mcp` on Linux), encrypted with
a key kept in the OS keyring, or in a `0600` key file when no keyring is available. Several accounts
can be connected.

To send email in local mode, add `"env": {"JMAP_MCP_ENABLE_SEND": "true"}` to the server entry.

**Static token.** For an agent without a browser, or a mail server account that should not go
through OAuth, the local mode also accepts a bearer credential issued by the mail server, such as a
Stalwart API key. Pass the token in `JMAP_MCP_TOKEN` (or in a file only its owner can read, with
`--token-file`) and the JMAP session URL with `--session-url`:

```json
{
  "mcpServers": {
    "mail": {
      "command": "jmap-mcp",
      "args": ["stdio", "--session-url", "https://mail.example.com/jmap/session"],
      "env": { "JMAP_MCP_TOKEN": "API_..." }
    }
  }
}
```

`--session-url` also accepts an email address, from which the session URL is discovered. The
session is opened at start, so a wrong token or URL stops the server with a message, and the account
is named after the session's username. The token is never a command-line flag, so that it stays out
of the process list. The session, API, upload and download endpoints must use the same HTTPS
origin when using a static token. When `--session-url` is a URL, its host may be on a private
network without `--allow-private-networks`, as for a pinned bridge (see Pinning below); a session
discovered from an email address keeps the guard. Give the key only the permissions the tools need: on Stalwart, a key with
replaced permissions needs at least `authenticate` (sign in), then for example `jmapMailboxGet`,
`jmapEmailQuery`, `jmapEmailGet`, `jmapThreadGet` and `jmapBlobGet` for reading.

### 5. Binary with systemd

```sh
sudo install -m 755 jmap-mcp /usr/local/bin/
sudo cp deploy/systemd/jmap-mcp.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now jmap-mcp
```

The unit listens on `127.0.0.1:8080` with a dynamic user and its state in `/var/lib/jmap-mcp`. Put
a TLS reverse proxy in front of it (any proxy that sends `X-Forwarded-Proto` and
`X-Forwarded-Host`), or set `JMAP_MCP_PUBLIC_URL`.

## Preparing the mail server

**Discovery.** The JMAP server is found from the email domain, as RFC 8620 §2.2 describes: an SRV
record `_jmap._tcp.example.com` pointing at the JMAP host, otherwise
`https://example.com/.well-known/jmap`. If your web site is not served by the mail server, add the
SRV record:

```
_jmap._tcp.example.com. 3600 IN SRV 0 1 443 mail.example.com.
```

The OAuth server is found from the JMAP host: RFC 9728 resource metadata, then RFC 8414 and OpenID
Connect discovery. It must be under the same registrable domain as the JMAP host (for example
`jmap.example.com` and `auth.example.com`); otherwise the bridge refuses the server.

**Client registration with Stalwart.** Nothing to do with the default settings: the bridge
registers itself as a public client with PKCE, which Stalwart accepts anonymously
(`anonymousClientRegistration`, on by default in Stalwart 0.16). Stalwart only issues confidential
clients to authenticated callers, so the bridge does not get a client secret this way; PKCE protects
the authorization code instead.

If the operator turned anonymous registration off, declare the client statically:

1. In Stalwart, Management › Directory › OAuth Clients, create a client with the redirect URI
   `https://mcp.example.com/callback` (and a secret if you want a confidential client).
2. Get the admin token of the bridge: `docker compose exec jmap-mcp /jmap-mcp admin-token` (or
   `jmap-mcp admin-token --data-dir /var/lib/jmap-mcp`).
3. Open `https://mcp.example.com/admin`, log in with any user name and the token as password, and
   enter the mail server (an email address or its URL), the client ID, the secret and the
   authentication method. They are stored encrypted in the bridge database.

The local mode registers itself as a public client, which Stalwart allows by default. When the
authorization server does not allow it, declare a client with `jmap-mcp client add` (see the next
section).

## Mail server delegating to an external identity provider

Some JMAP servers leave sign-in to an OpenID provider, for example Stalwart with an OIDC directory
behind Authentik. jmap-mcp then signs the user in at that provider and presents the provider's
access token to the JMAP server.

**Discovery.** jmap-mcp finds the JMAP session from the email domain (SRV record or
`/.well-known/jmap`), then reads the RFC 9728 metadata of the JMAP host at
`/.well-known/oauth-protected-resource`: its `authorization_servers` must name the provider's
issuer. The provider's own metadata comes from RFC 8414 or OpenID Connect discovery. Stalwart 0.16
keeps naming itself in these metadata even with an OIDC directory, so have the reverse proxy answer
`/.well-known/oauth-protected-resource` and its subpaths with the issuer of the provider. The
provider must be under the same registrable domain as the JMAP host (`mail.example.com` and
`auth.example.com`).

**Scopes and audience.** jmap-mcp requests `openid`, `profile`, `email` and `offline_access` when the
provider advertises them. It requests the mail, calendars and contacts scopes
(`urn:ietf:params:oauth:scope:mail`, `urn:ietf:params:oauth:scope:calendars` and
`urn:ietf:params:oauth:scope:contacts`) individually when the provider or the JMAP host's
RFC 9728 metadata advertises them. Calendar and contact scopes also require a matching
client registration. When that metadata names a `resource` on the JMAP host's own origin,
jmap-mcp sends it as the [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) resource indicator in
the authorization, device and token requests. A provider supporting resource indicators (for example
Pocket ID with an API for the JMAP server) then issues a token whose audience is the JMAP server and
which carries the scopes granted to jmap-mcp, so jmap-mcp can have its own client instead
of reusing the JMAP server's web client. The JMAP server finds the account from a claim of the token
or userinfo: `email` (`claimUsername: email` in Stalwart) or `preferred_username`, which needs
`profile`. The access token must carry an audience the JMAP server expects (`requireAudience` in
Stalwart): the resource, or else the client ID the JMAP server is configured for, otherwise the
server refuses the token.

**Static client.** Identity providers rarely offer dynamic client registration. Declare jmap-mcp on
the provider as a public client with PKCE S256 and the `authorization_code` and `refresh_token`
grants, with the redirect address of each mode you use:

- HTTP mode: `https://mcp.example.com/callback`. Then enter the client on the `/admin` page of the
  bridge, with the authentication method `none` for a public client, or declare it from the command
  line, without a running bridge, with `--http` and `--public-url` (the command stores the redirect
  address `<public URL>/callback`, as the page does):

  ```sh
  jmap-mcp client add --http alice@example.com --public-url https://mcp.example.com \
    --client-id stalwart-webui
  ```

  For a confidential client, pass the secret in `JMAP_MCP_CLIENT_SECRET` rather than
  `--client-secret`, so it stays out of the process list. A public client needs no secret.

  ```sh
  JMAP_MCP_CLIENT_SECRET=... jmap-mcp client add --http alice@example.com \
    --public-url https://mcp.example.com --client-id jmap-mcp
  ```

- Local mode: the loopback address on any port (RFC 8252), `http://127.0.0.1:<port>/callback`.
  Providers usually accept it as a regular expression, for example
  `^http://127[.]0[.]0[.]1:[0-9]+/callback$`. Then run:

  ```sh
  jmap-mcp client add alice@example.com --client-id stalwart-webui
  ```

  The command accepts an email address or the JMAP session URL, finds the provider and stores the
  client in the data directory; a running server uses it at the next `connect_account`. For a
  confidential client, add `--client-secret` (or set `JMAP_MCP_CLIENT_SECRET`) and, if needed,
  `--auth-method client_secret_post` (the default with a secret is `client_secret_basic`).

As long as no client is declared, the sign-in stops with a message that names the provider and
gives these steps.

#### Calendars and contacts access

New dynamic registrations request the advertised scopes and store the scopes returned
by the provider. A saved client without a scope list keeps requesting mail only.
For a static client, enable the desired permissions at the provider first. Then select
**Calendars** or **Contacts** on `/admin`, or add the corresponding flags to `client add`.
Both flags work independently in local and HTTP mode.

```sh
jmap-mcp client add alice@example.com --client-id jmap-mcp --client-calendars --client-contacts
```

**Example with Authentik.** Stalwart's OIDC directory points at the Authentik application
`stalwart-webui` (`issuerUrl: https://auth.example.com/application/o/stalwart-webui/`,
`requireAudience: stalwart-webui`, `claimUsername: email`). This application is a public client
with PKCE and the scopes `openid`, `email`, `profile` and `offline_access`, and its tokens carry the
audience Stalwart expects, so jmap-mcp reuses it: add the redirect addresses above to it, then
declare the client ID `stalwart-webui` with the method `none`. Authentik grants consent implicitly,
so once the loopback pattern is allowed, any program on a user's computer can obtain a token for
that user without them noticing; allow it only if the local mode is needed.

## Configuration

Every option is optional and only concerns the deployment. Each flag can also be set with the
environment variable `JMAP_MCP_<FLAG>` (for example `JMAP_MCP_ENABLE_SEND=true`).

| Flag | Default | Purpose |
|---|---|---|
| `--listen` | `:8080` | HTTP listen address (`serve`). |
| `--data-dir` | `$XDG_CONFIG_HOME/jmap-mcp` (`/data` in the image) | Database and master key. |
| `--public-url` | from `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-Prefix` | Public base URL of the bridge. |
| `--name` | `JMAP mail` (`JMAP mail (jmap-mcp)` in the resource metadata) | Display name shown by MCP clients for this server, for example `Mail archive`. |
| `--resource-url` | `<public URL>/mcp` | Public URL of the MCP endpoint, for a bridge mounted under a path (see below). Needs `--public-url`, on the same origin. |
| `--log-level` | `info` | `debug`, `info`, `warn` or `error`. Logs never contain secrets, codes or email bodies. |
| `--enable-send` | `false` | Register `send_email` and `send_permissions` when the server supports submission. |
| `--attachment-dir` | | Allow attaching files under this directory in stdio mode. Disabled by default. |
| `--read-only` | `false` | Read mail, calendars and contacts. Disables all changes to them and overrides `--enable-send`. |
| `--allowed-redirects` | empty | `serve`: comma-separated host names whose https redirect URIs OAuth clients may use (exact host, for example `claude.ai,chatgpt.com`), plus `loopback` for local apps. Other clients are refused at registration, for metadata documents and at authorization. Empty allows any client. |
| `--stateless` | `false` | Use stateless MCP Streamable HTTP transport (`serve`) instead of stateful sessions. POST-only; GET and DELETE return 405. |
| `--allow-private-networks` | `false` | Allow mail servers on private or loopback addresses (for example on the same LAN). It disables part of the SSRF protection. |
| `--session-url` | none | Pin the bridge to one JMAP server: the session URL, for example `https://mail.example.com/.well-known/jmap`. With a static token, the token's server, which may also be an email address to discover it from. |
| `--token-file` | | Local mode with a static token: file holding the token, readable only by its owner. `JMAP_MCP_TOKEN` passes the token directly instead. |

**Pinning.** With `--session-url` and no static token, the bridge connects only to that JMAP server. It skips the
discovery from email addresses, and every setup path (sign-in, `client add`, the `/admin` page)
refuses another server; `client add` takes the session URL, not an address. Sign-in asks for no
email address, neither on the sign-in page nor in local mode's `connect_account`, and the account's
address comes from the JMAP session, which must name it as an email address. Accounts already stored
for other servers are hidden, not deleted, so they come back if the pin is removed.

The pinned host may resolve to a private address (a server on your LAN), so
`--allow-private-networks` isn't needed and the two are mutually exclusive: the host name in the pin
is the one exception to the private-network guard, which stays on for every other host, and a
redirect from the pinned host to another host is refused. Give the host name in its ASCII form
(punycode for an internationalized name), without a trailing dot.

### Behind a reverse proxy under a path

To serve the bridge below a path of a host shared with other applications, set `--public-url` to that
path and `--resource-url` to the MCP endpoint's public URL, for example both to
`https://mail.example.com/mcp`. The proxy strips the `/mcp/` prefix from every request except the MCP
endpoint itself and the two metadata documents, which keep their path:

| Public path | Bridge path |
|---|---|
| `/mcp` | `/mcp` (MCP endpoint, resource and issuer) |
| `/mcp/...` (`authorize`, `token`, `register`, `revoke`, `callback`, `attachments/{token}`, `admin`) | `/...`, prefix stripped |
| `/.well-known/oauth-protected-resource/mcp`, `/.well-known/oauth-authorization-server/mcp` | same path |

The bridge serves MCP on `/mcp` only, so if `--resource-url` uses another path, the proxy must rewrite
it to `/mcp`.

The issuer is `--public-url`. The bridge serves the protected resource metadata at the path derived
from `--resource-url` (RFC 9728) and the authorization server metadata at the path derived from the
issuer (RFC 8414), as well as at the `/.well-known/<name>` and `/.well-known/<name>/mcp` paths it
always serves. Tokens are bound to `--resource-url`.

Commands: `jmap-mcp` or `jmap-mcp stdio` (local mode), `jmap-mcp serve` (HTTP mode),
`jmap-mcp client add` (static client, for the local mode or with `--http` for the HTTP mode), `jmap-mcp admin-token`,
`jmap-mcp healthcheck`, `jmap-mcp version`.

## Exposed endpoints

Everything below must be reachable through the reverse proxy, on the same host name.

| Path | Purpose |
|---|---|
| `/mcp` | MCP Streamable HTTP endpoint (bearer token required). |
| `/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/mcp` | Protected resource metadata (RFC 9728). |
| `/.well-known/oauth-authorization-server`, `/.well-known/oauth-authorization-server/mcp` | Authorization server metadata (RFC 8414). |
| `/register` | Dynamic client registration (RFC 7591). |
| `/authorize` | Authorization endpoint and the page asking for the email address. |
| `/callback` | Return from the mail server's sign-in. |
| `/token` | Token endpoint (authorization code, refresh token). |
| `/revoke` | Token revocation (RFC 7009). |
| `/attachments/{token}` | Signed, short-lived attachment downloads. |
| `/admin` | Static client declaration (admin token required). |
| `/healthz` | Health check. |
| `/` | Short description page. |

## Security

- Only tokens issued by the bridge are accepted, and only for its own resource URL; mail-server
  tokens never leave the bridge. Issued tokens are opaque random values stored as keyed hashes.
  Access tokens last one hour; refresh tokens rotate on every use and only work for their client,
  and reusing an old one revokes the whole chain. Replaying an authorization code revokes the tokens
  issued from it.
- PKCE S256 is mandatory. Redirect URIs must be HTTPS, loopback HTTP or a private-use scheme, and
  match the registration exactly (any port for loopback). `state` is echoed and the `iss` parameter
  (RFC 9207) is sent and checked. On the mail-server leg, `state`, `iss` and the `nonce` of the ID
  token are checked, and the flow is bound to the browser with a cookie.
- A JMAP host can only send users to an authorization server of its own registrable domain, so a
  hostile domain cannot collect tokens issued by another mail server. The user is identified by the
  issuer and the `sub` of the ID token (nonce, issuer and audience checked), not by what the JMAP
  server reports. Mail tokens are only sent to the host they were requested for, never after a
  redirect to another host.
- Every outbound request (discovery, OAuth, JMAP, client metadata documents) goes through a guard
  that accepts only HTTPS, resolves the name and refuses private, loopback and link-local addresses
  at connection time, and limits redirects.
- Secrets are generated on first start: a master key in the data directory (or the OS keyring in
  local mode), from which the database encryption key (AES-GCM), the token hashing key and the
  attachment URL key are derived. Mail-server tokens and client secrets are encrypted at rest.
- The OAuth endpoints are rate limited per client IP; `X-Forwarded-For` is only trusted when the
  request comes from a private address, that is from your reverse proxy. HTML pages use no JavaScript and send a strict
  Content Security Policy, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`. Attachments
  are always served as downloads (`application/octet-stream`, sandbox CSP).
- Sending email is off by default. When enabled, each message needs confirmation unless
  the user has authorized its exact sender. Permanent deletion, Sieve changes, out-of-office
  changes and edits to calendars and contacts require confirmation. In local mode, connecting an account whose
  address came from the model is confirmed too. With clients that cannot elicit, the model must pass
  `confirm=true` after asking the user, as the specification requires; keep tool approval enabled in
  such clients, since a prompt-injected model could set it.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Data

The data directory holds `master.key` (unless the OS keyring is used) and `jmap-mcp.db` (SQLite).
Back up both together: the database cannot be decrypted without the key. Deleting them disconnects
every account; users simply sign in again.

## Development

```sh
go test ./...                                  # unit tests, including replayed Stalwart exchanges
go test -tags integration ./...                # starts Stalwart in Docker
golangci-lint run ./...
```

The integration tests start `stalwartlabs/stalwart`, complete its setup through its API, create
accounts, import sample messages and run the real OAuth flows (browser, device, HTTP bridge with
the MCP SDK client). They also switch Stalwart to an OIDC directory backed by a minimal OpenID
provider (`internal/testenv/idp.go`) to cover the static client of both modes. The unit tests replay JMAP exchanges recorded from those runs; refresh them
with `JMAP_MCP_RECORD=$PWD/internal/tools/testdata/read go test -tags integration -run TestStalwartReadTools ./internal/tools`
(and `write` / `TestStalwartWriteTools` or `groupware` / `TestStalwartGroupware`).

The layout: `internal/jmapc` (JMAP client and discovery), `internal/mailauth` (OAuth client of the
mail server), `internal/mailview` (compact email views), `internal/tools` (MCP tools),
`internal/stdio` and `internal/httpd` (the two modes), `internal/store` (encrypted SQLite),
`internal/netguard` (SSRF guard).

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Choice of JMAP library

| Library | Assessment |
|---|---|
| [`git.sr.ht/~rockorager/go-jmap`](https://git.sr.ht/~rockorager/go-jmap) | Used by aerc, covers core, mail and push. Last release v0.5.3 in February 2025, no Sieve. |
| [`github.com/mikluko/jmap`](https://github.com/mikluko/jmap) | Maintained fork of the above (v0.26.0, February 2026): same coverage, including EmailSubmission, Identity and VacationResponse, plus Sieve scripts (RFC 9661). **Chosen.** |
| [`github.com/rhyselsmore/go-jmap`](https://github.com/rhyselsmore/go-jmap) | Recent and well designed, but announced as "not yet usable" and without EmailSubmission or Identity. |

`mikluko/jmap` provides the method and object types. The transport is completed in
`internal/jmapc` without forking: its upload sends the wrong `Content-Type`, its download hardcodes
the name and type, and its session decoding fails on capabilities it does not know.

## Decisions

Points where the initial specification turned out to be inaccurate, or where a choice had to be
made, checked against the actual software in October 2026:

1. **Stalwart client registration.** The Stalwart reference gives `anonymousClientRegistration`
   a default of `true` (another page says `false`), and Stalwart 0.16.27 accepts anonymous
   registration, but only of public clients: a confidential client always needs an authenticated
   caller with the `oauthClientRegistration` permission. The bridge therefore asks for a
   confidential client, falls back to a public client with PKCE, and offers the `/admin` page for a
   statically declared client.
2. **Finding Stalwart's OAuth server.** Stalwart serves the JMAP session anonymously (HTTP 200) and
   only challenges API calls, and the session host found from the email domain can differ from the
   OAuth issuer (`example.com` versus `mail.example.com`). The bridge reads the RFC 9728 document at
   the session origin before trying RFC 8414 and OpenID discovery there.
3. **Elicitation with MCP 2026-07-28.** Go SDK v1.8.0 implements the 2026-07-28 protocol, which
   forbids server-initiated elicitation requests during a tool call: the server must return the
   questions in the result and the client retries (SEP-2322, multi round-trip requests). The tools
   use that mechanism and fall back to classic `elicitation/create` for clients on older versions.
4. **Registry name.** The registry grants `io.github.<owner>/*` with the exact case of the GitHub
   owner and compares names case-sensitively, so the server is published as
   `io.github.kOlapsis/jmap-mcp`, not `io.github.kolapsis/jmap-mcp`.
5. **Binary in the registry.** The registry has no plain binary package type. The binary is
   published as an MCP bundle (`.mcpb`: macOS universal and Windows x64, for Claude Desktop) and the
   image as an OCI package (local mode with a persistent volume, signing in with the device flow).
6. **Default account.** Asking which account to use on every call would make several accounts
   unusable. The account is asked once, when several are connected and none is the default, and
   the answer becomes the default (`list_accounts` changes it).
7. **Local token storage.** The local mode uses the same encrypted SQLite store as the HTTP mode;
   the OS keyring holds the master key rather than each token.
8. **Issued tokens.** Opaque tokens stored as keyed hashes rather than signed JWTs: they can be
   revoked, and refresh token reuse can be detected.
9. **Sieve and out-of-office.** Writing or activating a filtering rule can redirect or drop mail, and
   an automatic reply sends text to everyone who writes: both require the same confirmation as
   sending.
10. **Same-domain authorization server.** Following a JMAP host's metadata to any authorization
    server would let a hostile domain receive tokens issued by another server (and, in HTTP mode,
    claim another user's identity). The JMAP host and the issuer must share their registrable
    domain, and the user identity comes from the ID token. A provider whose JMAP host and OAuth
    server sit on unrelated domains is therefore not supported.

## Releasing

Every push to `main` builds the image and pushes `ghcr.io/kolapsis/jmap-mcp:main` (workflow
`image.yml`). Maintainers publish a version by pushing a `vX.Y.Z` tag. The release workflow runs GoReleaser (archives, checksums, SBOMs,
multi-arch image on GHCR with semver and `latest` tags, Homebrew cask pushed to
[kOlapsis/homebrew-tap](https://github.com/kOlapsis/homebrew-tap) with the deploy key stored in the
`HOMEBREW_TAP_DEPLOY_KEY` secret), builds and uploads `jmap-mcp.mcpb`, then publishes `server.json` to the MCP registry with
GitHub OIDC.

One-time setup: make the `jmap-mcp` package public in the organization's GitHub packages after the
first release (the registry only verifies public images), then re-run the `mcp-registry` job. Set
the repository topics so that directories such as Glama find it:

```sh
gh repo edit kOlapsis/jmap-mcp --description "MCP server giving AI assistants OAuth access to JMAP mailboxes (Stalwart and others)" \
  --homepage https://github.com/kOlapsis/jmap-mcp --add-topic mcp,mcp-server,jmap,stalwart,email
```

## License

[Apache-2.0](LICENSE)
