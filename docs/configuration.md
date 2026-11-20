# Configuration

AppShield is configured only through environment variables. It reads them once at boot and
validates them. If the configuration is invalid or contradictory, the gate refuses to start and
prints the reason; it never boots with a guessed configuration. Warnings print at boot without
stopping it.

## Upstream (required)

| Variable | Default | Notes |
|---|---|---|
| `BACKEND_HOST` | — | Hostname of the app. Letters, digits, `.`, `_` and `-` only. Resolved again on every connection, so a backend container that restarts on a new IP is picked up. |
| `BACKEND_PORT` | — | 1–65535 |
| `LISTEN_PORT` | — | The port the gate listens on (80 is typical inside a container) |

## Public address

| Variable | Default | Notes |
|---|---|---|
| `PUBLIC_URL` | — | Comma-separated origins the app is served at, such as `https://app.example.com`. The first is canonical: it is the fallback redirect target and the OAuth issuer. No paths allowed. **Required with `OIDC_ISSUER_URL`.** |
| `APP_NAME` | container hostname | Registrar mode builds `<APP_NAME>-<suffix>` hosts from this when `PUBLIC_URL` is unset. It is also the `aud` of identity assertions. |
| `REDIRECT_HOST_SUFFIXES` | — | Registrar mode only: the guess sent before the registrar answers |
| `TRUSTED_PROXIES` | `private` | Peers whose `X-Forwarded-*` headers are believed. Accepts CIDRs, IPs, `private` (loopback, RFC 1918, ULA, link-local), `none` or `*`, comma-separated. See README "Running behind a proxy". |

## Password

| Variable | Default | Notes |
|---|---|---|
| `PASSWORD` / `PASSWORD_FILE` | — | Without OIDC: password mode. With OIDC: the break-glass fallback, accepted only while SSO is unavailable. `PASSWORD` is used verbatim; the `_FILE` form is trimmed. |
| `USER` | `admin` | The username for the password |
| `USERS_FILE` | — | Several accounts, one `user:hash` line each, as `htpasswd -nB <user>` writes them. Only bcrypt (`$2y$`, `$2b$`, `$2a$`) is accepted; any other line refuses the boot with its line number. Re-read within 2 s of a change, with no restart. Changing a user's password or removing the user ends that user's sessions, and a broken edit keeps the last good accounts. It works alone or beside `PASSWORD`, whose `USER` it can't redefine, and with OIDC it is a fallback like `PASSWORD`. Each user reaches the backend under their own name. |
| `FALLBACK_SESSION_HOURS` | `12` | Lifetime of a session opened with the fallback password |
| `AUTH_MODE` | — | `none` runs without authentication. Unset, a gate with neither OIDC, `PASSWORD` nor `USERS_FILE` **generates** a password into `password` next to `SESSIONS_FILE` (`/data/password`), keeps it across restarts, and logs it at every boot. `AUTH_MODE=none` combined with any authentication refuses to boot. |

## OIDC: your own client

| Variable | Default | Notes |
|---|---|---|
| `OIDC_ISSUER_URL` | — | Enables OIDC with a client you registered yourself. Trailing `/` trimmed. |
| `OIDC_CLIENT_ID` | — | Required |
| `OIDC_CLIENT_SECRET` / `OIDC_CLIENT_SECRET_FILE` | — | One of them is required. The `_FILE` form reads a Docker secret. Setting both is refused. |
| `OIDC_INTERNAL_ISSUER_URL` | — | Optional. The same issuer reached on a private address, such as `http://keycloak:8080/realms/main`. The gate sends its own discovery, token and JWKS requests there; the browser and the token `iss` keep the public issuer. |

## OIDC: registrar-issued client

| Variable | Default | Notes |
|---|---|---|
| `OIDC_REGISTRAR_URL` | — | Enables OIDC through a registrar ([registrar.md](registrar.md)). Cannot be combined with `OIDC_ISSUER_URL`. |

## OIDC: both sources

| Variable | Default | Notes |
|---|---|---|
| `OIDC_SCOPES` | `openid profile email`; registrar mode adds `groups` | Space- or comma-separated. `openid` is always added. |
| `OIDC_USERNAME_CLAIM` | — | Claim used as the username before the default chain (`preferred_username`, `email`, `sub`) |
| `OIDC_GROUPS_CLAIM` | `groups` | Dotted path into the ID token, such as `realm_access.roles`. The value may be an array or a single string. A claim whose name contains dots is matched whole first. |
| `OIDC_REQUIRED_GROUPS` | — | Comma-separated. A user must be in at least one. Warns if the scopes don't request `groups` while the claim is the default. |

## Sessions

| Variable | Default | Notes |
|---|---|---|
| `SESSION_DURATION_HOURS` | `720` | Lifetime of a gate session (decimals allowed) |
| `SESSIONS_FILE` | `/data/sessions.json` | Where sessions are persisted. Mount `/data`. |
| `SESSION_COOKIE_NAME` | `appshield_session_<8 hex>` | The cookie this gate writes. By default the suffix is derived from `APP_NAME` (the container hostname), so gates sharing a host on different ports keep separate sessions. The gate reads back its own name and any `appshield_session*` cookie whose value is one of its sessions, so a 4.1 cookie or a renamed container keeps the user signed in. Letters, digits, `_` and `-`. |

## Identity propagation

| Variable | Default | Notes |
|---|---|---|
| `IDENTITY_HEADERS` | `on` | `off` stops forwarding identity. Client-sent identity headers are stripped either way. |
| `IDENTITY_ASSERTION_SECRET` | — | Enables `X-AppShield-Assertion` and the revocation API (`/AppShield/sessions/revoke`) |
| `IDENTITY_ASSERTION_TTL_SECONDS` | `60` | Minimum 5 |

## OAuth 2.1 broker

| Variable | Default | Notes |
|---|---|---|
| `OAUTH_RESOURCE` | — | Absolute URL of the protected resource. Its path is what requires a Bearer token. Requires OIDC. |
| `OAUTH_SCOPE` | `access` | The scope the resource advertises and grants |
| `OAUTH_DATA_DIR` | `/data/oauth` | Signing key, clients and grants. Must persist. |

## Unauthenticated bypasses

| Variable | Default | Notes |
|---|---|---|
| `ALLOWED_PATHS` | — | Comma-separated path prefixes, matched on whole segments. Entries under `health`, `AppShield` or `nhl-auth` are refused at boot. |
| `ALLOWED_EXTENSIONS` | — | Comma-separated file extensions |
| `ALLOW_HASH_CONTENT_PATHS` | `false` | Bypass a first path segment of exactly 40 lowercase hex characters |

## Proxy tuning

| Variable | Default | Notes |
|---|---|---|
| `PROXY_BUFFERING` | `off` | `on` flushes every 100 ms instead of on every write |
| `PROXY_REQUEST_BUFFERING` | `off` | |
| `PROXY_CONNECT_TIMEOUT` | `300s` | Bare seconds, or `ms`/`s`/`m`/`h`/`d` |
| `PROXY_SEND_TIMEOUT` | `300s` | |
| `PROXY_READ_TIMEOUT` | `300s` | Time to the response headers |
| `CLIENT_MAX_BODY_SIZE` | `0` | `0` means unlimited. Accepts `k`/`m`/`g` suffixes. |
| `DEBUG` | `false` | Per-request logging |

## Removed settings

Each of these still logs a warning when set. The first two also refuse the boot when they were
the only authentication configured, so an old compose file can never silently expose its backend.

| Variable | Removed in | Replacement |
|---|---|---|
| `AUTH_HASH` | 3.0 | OIDC for people, `OAUTH_RESOURCE` for machines |
| `CREDENTIAL_VALIDATE_URL` | 2.0.8 | — |
| `AUTH_HASH_MODE`, `AUTH_HASH_FILE` | 3.0 | — |
| `CREDENTIAL_CACHE_TTL_SECONDS` | 2.0.8 | — |
| `MCP_OAUTH_RESOURCE` | 4.0 | `OAUTH_RESOURCE`, same value |
| `OAUTH_LEGACY_SWEEP` | 4.0 | Delete the 2.x directories by hand ([upgrading.md](upgrading.md)) |

## Gate paths

| Path | Purpose |
|---|---|
| `/health` | `200 OK`, unauthenticated |
| `/AppShield/login` | Password form (GET) and its submission (POST). In OIDC mode it redirects to SSO. |
| `/AppShield/logout`, `/AppShield/logged-out` | Sign-out, and the landing page after it |
| `/AppShield/sessions/revoke` | Revocation API |
| `/AppShield/sso/login`, `/AppShield/sso/callback`, `/AppShield/sso/backchannel-logout` | OIDC relying party |
| `/AppShield/oidc/*`, `/AppShield/interaction/*`, `/AppShield/oauth` | OAuth broker, when enabled |
| `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource` | Broker discovery, when enabled. Otherwise proxied to the backend. |
| `/nhl-auth/*` | Pre-4.0 names of the gate routes, served as permanent aliases |

The whole `/AppShield/` prefix is reserved even when the broker is off.
