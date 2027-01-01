# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Shared mailboxes: other mail accounts in the JMAP session of a connected account, such as group
  mailboxes the user is a member of, appear in `list_accounts` (`shared`, `via`) and are used by the
  mail tools when passed as `account`. They are never the implicit account; calendar and contact
  tools refuse them.

## [0.4.0] - 2026-12-20

### Added

- Read and manage events and contacts on servers advertising JMAP Calendars or Contacts.
  Select calendars and address books by name or ID and edit a recurring series or one
  occurrence. Read-only mode excludes both write tools.
- Keep older mail-only OAuth registrations working. For static clients, declare optional
  calendar and contact scopes on `/admin` or with `--client-calendars` and `--client-contacts`.
- Attach files from a dedicated local directory (`--attachment-dir`, stdio only) or reuse
  an existing attachment from the same account. `get_attachment` supports explicit
  `base64` and `location` formats.
- With `--enable-send`, `send_permissions` can remember and revoke user approval for a
  specific sender address on one account. HTTP grants are also specific to the OAuth client.
- Optional stateless Streamable HTTP transport for `serve`, enabled with `--stateless` or
  `JMAP_MCP_STATELESS=true`.
- The RFC 8707 resource indicator: when the JMAP host's RFC 9728 metadata names a resource on its
  own origin, it is sent in the authorization, device and token requests, and the mail scope is
  requested when that metadata advertises it. An OpenID provider supporting resource indicators,
  such as Pocket ID, then issues tokens for the JMAP server with only the mail scope, so jmap-mcp
  no longer needs to reuse the JMAP server's web client.
- Static bearer token for the local mode, such as a Stalwart API key: `JMAP_MCP_TOKEN` or
  `--token-file`, with `--session-url` (a session URL or an email address to discover it from). The
  session is opened at start and the account is named after its username.
- `--read-only` (`JMAP_MCP_READ_ONLY`) limits both modes to reading mail, calendars and
  contacts. It overrides `--enable-send`. The server instructions, the consent page and
  the status resource reflect this setting.
- `--name` (`JMAP_MCP_NAME`) sets the display name MCP clients show for this server: the title in
  the MCP server info and, in `serve`, the `resource_name` of the protected resource metadata. Without
  it the names are unchanged.
- `--resource-url` (`JMAP_MCP_RESOURCE_URL`) sets the public URL of the MCP endpoint for deployments
  mounted under a path behind a reverse proxy. The metadata routes and the `resource_metadata` URL in
  the 401 challenge follow RFC 9728 and RFC 8414 path insertion.
- `jmap-mcp client add --http` declares the static client of the HTTP mode from the command line,
  as the `/admin` page does, with the redirect address `<public URL>/callback` taken from
  `--public-url`. Set `JMAP_MCP_CLIENT_SECRET` to declare a confidential client.
- `--session-url` without a static token pins the bridge to one JMAP server, in both modes: no
  discovery, no email prompt at sign-in (the JMAP session names the account), and every setup path
  refuses another server. The pinned host may be on a private network without
  `--allow-private-networks`, which a pin refuses; every other host keeps the guard. Accounts of
  other servers are hidden, not deleted. A session URL given with a static token gets the same
  exemption.

### Removed

- `--dev-token` and `--dev-session-url`, replaced by the static token options above.

### Fixed

- A draft with attachments and no text body no longer references a missing body part.
- Sending an existing draft checks that its From address matches the selected identity.
- ChatGPT could not connect to `serve`: its Client ID Metadata Document prefers `private_key_jwt`
  but also lists `none` in `token_endpoint_auth_methods_supported` (MCP SEP-3149), and the bridge
  rejected it as an unknown application. Such documents are now served as public clients with PKCE,
  unless they name a loopback redirect address.
- Dynamic client registration with Stalwart 1.x, which refuses the device grant to dynamically
  registered clients: the local mode registers again without it and then signs in through the
  browser only.
- Sign-in through an OpenID provider when the mail server names accounts from
  `preferred_username`: the `profile` scope is now requested when the provider advertises it.
  Without it the provider left the claim out, and Stalwart fell back to the email address and
  refused the sign-in when its domain wasn't the mail domain.
- `get_email`, `get_thread` and the quote of a reply had an empty body for a multipart/alternative
  message whose text/plain part is empty and whose content is only in the HTML part, as some bulk
  senders do. The HTML parts are now converted when a text part is blank.
- Several local-mode processes sharing a data directory, one per MCP client, signed each other's
  accounts out: each refreshed the expired mail token with the refresh token it had read at start,
  and a server rotating refresh tokens, such as Stalwart, saw the reuse and revoked them all. The
  refresh now goes through the database under its write lock, so one process redeems the refresh
  token and the others use the token it stored.

## [0.3.2] - 2026-12-16

### Security

- The HTTPS-only guard checked redirect targets only. A JMAP session document naming a plain
  `http://` API, download or upload URL made the bridge send the mail access token unencrypted.
  Every outbound request is now checked before it is sent
  ([GHSA-mhv8-2287-f94v](https://github.com/kOlapsis/jmap-mcp/security/advisories/GHSA-mhv8-2287-f94v)).

## [0.3.0] - 2026-10-24

### Added

- Mail servers that delegate sign-in to an external OpenID provider, such as Stalwart with an OIDC
  directory behind Authentik: the `email` scope is requested when the provider advertises it, and
  `jmap-mcp client add` declares a static client for the local mode.

### Changed

- When the authorization server does not support dynamic client registration, the sign-in error
  names it and explains how to declare a static client.

### Fixed

- A rotated refresh token is saved even when the access token issued with it is unchanged.

## [0.2.0] - 2026-10-24

### Added

- `create_folder` tool: creates a folder, at the top level or inside a parent folder.

## [0.1.1] - 2026-10-23

### Added

- Homebrew cask in [kOlapsis/homebrew-tap](https://github.com/kOlapsis/homebrew-tap):
  `brew install --cask kolapsis/tap/jmap-mcp`.

### Changed

- Vulnerabilities are reported through GitHub private reporting only.

## [0.1.0] - 2026-10-23

First release.

### Added

- JMAP core: autodiscovery from an email address (DNS SRV `_jmap._tcp`, then
  `/.well-known/jmap`), session handling tolerant of unknown capabilities,
  blob upload and download, JMAP error model.
- SSRF guard for every outbound request: HTTPS only, no private, loopback or
  link-local destinations, checked at connection time, limited redirects.
- Compact email representation: summaries, full messages with HTML converted
  to text and bodies truncated with an explicit flag.
- Read tools over stdio: `list_accounts`, `list_mailboxes`, `search_emails`,
  `get_email`, `get_thread`, `get_attachment`, and the `jmap-mcp://status`
  resource.
- Local OAuth for the stdio mode: the process discovers the mail server's
  authorization server (RFC 9728, RFC 8414, OpenID discovery), registers
  itself as a public client (RFC 7591), signs in through the browser with a
  loopback redirect and PKCE, or through the device flow (RFC 8628) when no
  browser can be opened. Tokens are refreshed transparently.
- `connect_account` tool; the email address is asked by elicitation when the
  client supports it. Several accounts can be connected; when no default is
  set, the account is asked once and remembered.
- Write tools: `update_emails` (read, flagged), `move_emails` (by id, role or
  name), `delete_emails` (trash by default, permanent destruction only after
  confirmation), `create_draft` (replies with In-Reply-To, References, quote
  and reply-all recipients, attachments uploaded to the server) and
  `send_email` (disabled unless `--enable-send`; every message is confirmed by
  the user through elicitation, or by an explicit `confirm` argument when the
  client cannot ask).
- Optional tools registered only when the server announces the capability:
  `list_identities` and `send_email` (submission), `vacation_response`,
  `sieve_scripts` (RFC 9661, changes confirmed by the user).
- Elicitation works with clients on the 2026-07-28 protocol (multi round-trip
  requests) and with older clients (direct `elicitation/create`).
- HTTP mode (`jmap-mcp serve`) for remote clients such as Claude.ai and
  Claude Code: OAuth 2.1 resource server (RFC 9728 metadata, audience check on
  every request), minimal authorization server (RFC 8414 metadata, PKCE S256,
  RFC 8707 resource indicators, dynamic registration, Client ID Metadata
  Documents, refresh token rotation with reuse detection, revocation) and
  OAuth client of the mail server. Mail tokens never reach the MCP client.
- Consent page asking only for the email address; sign-in happens on the mail
  server. Fallback `/admin` page to enter a statically declared client when the
  mail server refuses dynamic registration.
- Short-lived signed attachment URLs, public URL derived from `X-Forwarded-*`,
  security headers, rate limiting on the OAuth endpoints, one MCP server per
  user.
- Encrypted SQLite store (AES-GCM, master key generated on first start and
  kept in the OS keyring when available, otherwise in a 0600 file).
- Distribution: multi-arch distroless image on GHCR (non-root, `/data` volume,
  `healthcheck` command), Docker Compose example for Traefik, Caddy example,
  systemd unit, GoReleaser configuration (archives, checksums, SBOMs, image,
  Homebrew cask), Claude Desktop bundle (`.mcpb`), `server.json` for the MCP
  registry, CI and release workflows, an image workflow pushing
  `ghcr.io/kolapsis/jmap-mcp:main` on every change of the main branch,
  Dependabot.
- Security hardening after review: the JMAP host and its authorization server
  must share a registrable domain; the user identity comes from the verified
  ID token; mail tokens are not sent after cross-host redirects; confirmations
  are bound to the exact content and show the full message and attachment
  names; out-of-office changes and model-supplied account connections are
  confirmed; refresh tokens and revocation are bound to their client; a replayed
  authorization code revokes its tokens; the rate-limit key only trusts
  `X-Forwarded-For` from private addresses.
- Integration tests against Stalwart in Docker, and unit tests replaying the
  recorded JMAP exchanges.

[Unreleased]: https://github.com/kOlapsis/jmap-mcp/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/kOlapsis/jmap-mcp/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/kOlapsis/jmap-mcp/compare/v0.3.1...v0.3.2
[0.3.0]: https://github.com/kOlapsis/jmap-mcp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/kOlapsis/jmap-mcp/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/kOlapsis/jmap-mcp/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/kOlapsis/jmap-mcp/releases/tag/v0.1.0
