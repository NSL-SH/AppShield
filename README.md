# AppShield

AppShield is an authentication gate you put in front of a web app that has no login of its own,
or whose login you would rather not expose. It is a reverse proxy: a request reaches the app only
once AppShield has authenticated it, and the app is told who the user is through the standard
forward-auth headers.

- **Sign-in:** single sign-on with any OpenID Connect provider (Keycloak, Authentik, Authelia,
  Dex, Zitadel, Google, …), or usernames and passwords (one in the env, or an htpasswd file). The password can also serve as SSO's
  fallback, and a gate with nothing configured generates one rather than running open.
- **Identity:** the user's name, email and groups reach the backend as `Remote-User` & co, with
  an optional signed assertion.
- **Machine access:** an optional OAuth 2.1 authorization server for API and MCP clients on one
  path of the app.
- **Runtime:** one static Go binary on `scratch`, about 14 MB, running unprivileged. It handles
  websockets, SSE and streaming out of the box.

AppShield is a standalone tool. It needs no platform: one container in front of one app, with a
password or with your own OpenID Connect provider, is the whole setup (both quick starts below).
A platform that runs many gated apps registers one client per gate at its provider and hands each
gate its credentials through the environment ([Platform integration](#platform-integration));
nothing in the gate depends on a platform.

## Quick start: password

```yaml
services:
  myapp:                                   # the gate takes the public name
    image: ghcr.io/nsl-sh/appshield:5.1.1
    environment:
      BACKEND_HOST: myapp-backend
      BACKEND_PORT: "8080"
      LISTEN_PORT: "80"
      USER: admin
      PASSWORD: change-me
    volumes:
      - ./appshield:/data                  # sessions survive a recreate
  myapp-backend:                           # never published: only the gate reaches it
    image: your/app:1.2.3
```

Put your TLS reverse proxy (Caddy, Traefik, nginx) in front of `myapp:80`.
[docs/recipes.md](docs/recipes.md) has ready-made Caddy, Traefik and nginx setups.

### Several people: a users file

```yaml
    environment:
      USERS_FILE: /run/secrets/users         # instead of USER/PASSWORD, or beside them
    volumes:
      - ./users:/run/secrets/users:ro
```

```bash
htpasswd -nB alice >> users     # one line per person; Apache's htpasswd, or:
docker run --rm httpd:2.4-alpine htpasswd -nbB bob 'their-password' >> users
```

Each person signs in with their own name, which the backend receives as `Remote-User`. Edits
apply within 2 seconds, with no restart. Removing a line, or changing a password, ends that
person's sessions.

## Quick start: OpenID Connect

1. Create a **confidential** client (authorization code flow) at your provider. Register:

   | Setting | Value |
   |---|---|
   | Redirect URI | `https://app.example.com/AppShield/sso/callback` |
   | Post-logout redirect URI | `https://app.example.com/AppShield/logged-out` |
   | Back-channel logout URI (optional) | `https://app.example.com/AppShield/sso/backchannel-logout` |

2. Configure the gate:

```yaml
    environment:
      BACKEND_HOST: myapp-backend
      BACKEND_PORT: "8080"
      LISTEN_PORT: "80"
      PUBLIC_URL: https://app.example.com
      OIDC_ISSUER_URL: https://id.example.com/realms/main
      OIDC_CLIENT_ID: myapp
      OIDC_CLIENT_SECRET_FILE: /run/secrets/oidc   # or OIDC_CLIENT_SECRET
      # OIDC_REQUIRED_GROUPS: admins               # only these may enter
```

Every unauthenticated request now goes through the provider's login. Because PKCE is always on,
the provider only needs to allow the code flow. The gate's endpoints do not need to be reachable
from the provider, with one exception: back-channel logout is a server-to-server POST, so the
provider must be able to reach that URI.

**Provider notes**

| Provider | Notes |
|---|---|
| Keycloak | The issuer is `https://<host>/realms/<realm>`. For roles, use `OIDC_GROUPS_CLAIM=realm_access.roles` and make sure the roles mapper adds them **to the ID token**. Otherwise add a group-membership mapper named `groups`. |
| Authentik | The issuer is `https://<host>/application/o/<slug>`. Groups arrive in the `groups` claim with the default profile mapping. |
| Authelia | The issuer is the Authelia URL. Add `groups` to the client's `scopes` and set `OIDC_SCOPES="openid profile email groups"`. |
| Dex | Add the gate to `staticClients`. Dex supports the `groups` scope. Set `OIDC_SCOPES` to include it. |
| Google | The issuer is `https://accounts.google.com`. Google has no groups claim, so leave `OIDC_REQUIRED_GROUPS` unset. |

The gate only reads the **ID token**. A claim that your provider only puts in the access token is
invisible to it.

## How it decides

| Configured | Mode | An anonymous browser gets |
|---|---|---|
| `OIDC_ISSUER_URL` (+ client id/secret, `PUBLIC_URL`) | OIDC | Redirected to your provider |
| OIDC + `PASSWORD` | OIDC, with a break-glass password | SSO. The password is accepted only while SSO is unavailable. |
| `PASSWORD` (`USER` defaults to `admin`) and/or `USERS_FILE` | Password | The login form at `/AppShield/login` |
| nothing | Password, **generated** | The login form. The password is created in `/data/password` and printed in the gate's log at every boot. |
| `AUTH_MODE=none` | None | Proxied straight through |

OIDC wins over a password. An incomplete OIDC configuration refuses to boot, and so does
`OIDC_REGISTRAR_URL`, whose registrar mode was removed in 5.0 ([upgrading](docs/upgrading.md)). **A gate never runs open by accident:** with nothing configured it
generates a password, and running without authentication takes an explicit `AUTH_MODE=none`.
Every setting is listed in [docs/configuration.md](docs/configuration.md).

### When SSO is down: the fallback password

Give an OIDC gate a `PASSWORD` as well and it becomes a break-glass key. While the provider
answers, the password is refused and the form isn't even shown, so it is never a
second way in day to day. While sign-in is unavailable, the "Sign-in is starting up" page offers
**Sign in with the app password**:

- A fallback session lasts `FALLBACK_SESSION_HOURS` (12 by default), not the normal 30 days.
- It identifies as `USER` with `X-AppShield-Method: password`.
- `OIDC_REQUIRED_GROUPS` does not apply to it, so treat the password as an admin credential.

People who were already signed in are unaffected by an outage: the gate does not contact the
provider on each request.

### SSO supplied by the platform

A compose file that is meant to run on more than one platform should not hardcode SSO. It should
take it from the environment:

```yaml
      OIDC_ISSUER_URL: "${OIDC_ISSUER_URL:-}"         # set by the platform when it offers SSO
      OIDC_CLIENT_ID: "${OIDC_CLIENT_ID:-}"
      OIDC_CLIENT_SECRET: "${OIDC_CLIENT_SECRET:-}"
      PUBLIC_URL: "${APP_URLS:-}"
      PASSWORD: "${APP_PASSWORD:-}"                   # fallback, or the only login without SSO
```

- **Where the platform sets them** (Maison registers a client for the app and writes these into
  its env when the box has SSO), the app gets SSO, with the password as its fallback.
- **Where it doesn't** (a box with no SSO), the same file yields a password-protected app. With
  no password either, the gate generates one.

## Running behind a proxy

AppShield speaks plain HTTP. **TLS is your reverse proxy's job.** The gate needs that proxy's
`X-Forwarded-Proto` and `X-Forwarded-Host` to build redirect URIs and mark cookies `Secure`.

`TRUSTED_PROXIES` controls who may set those headers. The default, `private`, trusts loopback,
RFC 1918 and IPv6 unique-local addresses, which covers a proxy on the same Docker network. A
peer outside the list has its `X-Forwarded-*`, `X-Real-IP` and `Forwarded` headers dropped
before anything reads them. You can also give explicit CIDRs, or `none`. Use `*` only when the
gate is unreachable except through the proxy.

The backend receives `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`,
`X-Forwarded-Port` and `X-Real-IP`. `X-Real-IP` is the client address behind the trusted proxies.

## What the backend receives

On by default. Turn it off with `IDENTITY_HEADERS=off`.

| Header(s) | Value |
|---|---|
| `Remote-User`, `X-Forwarded-User`, `X-Forwarded-Preferred-Username`, `X-Auth-Request-User`, `X-Auth-Request-Preferred-Username` | Username: `OIDC_USERNAME_CLAIM`, then `preferred_username`, `email`, `sub`. In password mode it is `USER`. |
| `Remote-Email`, `X-Forwarded-Email`, `X-Auth-Request-Email` | Email claim |
| `Remote-Name` | Display name |
| `Remote-Groups`, `X-Forwarded-Groups`, `X-Auth-Request-Groups` | Comma-separated groups (`OIDC_GROUPS_CLAIM`) |
| `X-AppShield-Method` | `oidc`, `password` or `oauth` |
| `X-AppShield-Sub` | Subject identifier: the provider's `sub` (`oidc`), or the token's `sub` (`oauth`) |
| `X-AppShield-Assertion` | A signed HS256 JWT of all of the above, sent when `IDENTITY_ASSERTION_SECRET` is set |

The `Remote-*` names are the Authelia/Traefik convention. The `X-Forwarded-*` and
`X-Auth-Request-*` names are the oauth2-proxy convention. An app that supports "authentication by
trusted proxy" therefore works with no changes. `oauth` callers are machines and get no
`Remote-User`.

### Trust model

- **The gate always wins over the client.** On every route, bypasses included, the whole header
  set is stripped and rewritten, so a client-sent `Remote-User: admin` never reaches the backend.
- **The gate does not win over the network.** Anything else that can reach the backend directly
  can send whatever headers it likes. Keep the backend reachable only by its gate. If anything
  else shares its network, set `IDENTITY_ASSERTION_SECRET` and have the backend verify
  `X-AppShield-Assertion` instead of trusting plain headers. The assertion has
  `iss=appshield` and `aud=APP_NAME`, and it expires after `IDENTITY_ASSERTION_TTL_SECONDS`
  (60 by default). It is minted per request and is not a session token.

## Restricting who may enter

`OIDC_REQUIRED_GROUPS=admins,ops` admits an OIDC user only if they are in at least one of these
groups. It is checked at the callback, so a refused user gets one clear 403 and no cookie. It is
checked again on every request, so tightening the list evicts sessions that already exist. A
token with no groups claim fails closed. Machine (`oauth`) access is exempt.

## Paths that skip authentication

| Setting | Effect |
|---|---|
| `ALLOWED_PATHS=api/health,manifest.webmanifest` | That path and everything below it |
| `ALLOWED_EXTENSIONS=css,js,png` | Any path ending in these |
| `ALLOW_HASH_CONTENT_PATHS=true` | A first path segment of exactly 40 lowercase hex characters (Stremio-style content URLs, where the hash is the capability) |

Bypassed requests still have every identity header stripped. Paths under `/AppShield/` and
`/health` are the gate's own and can never be bypassed or reach the backend.

## Sessions, sign-out and revocation

- **Session cookie:** `appshield_session_<8 hex>` (one name per gate, `SESSION_COOKIE_NAME` to
  choose it) is host-only, `HttpOnly`, `SameSite=Lax`, and `Secure`
  when the request arrived over HTTPS. Its lifetime is `SESSION_DURATION_HOURS` (720 by default).
  Sessions persist to `/data/sessions.json`. Changing `PASSWORD` kills every `PASSWORD`
  session, and changing or removing a `USERS_FILE` entry kills that user's.
- **Sessions follow the sign-in methods:** at boot the gate drops every persisted session whose
  sign-in method is no longer configured, and logs how many in one line. OIDC sessions go when
  OIDC is not configured (an app whose SSO was turned off restarts without `OIDC_*`, and nobody
  stays signed in through it), or when they were opened through a different
  `OIDC_ISSUER_URL` or `OIDC_CLIENT_ID`. `PASSWORD` sessions go when no password is set (nor
  generated), and `USERS_FILE` sessions when there is no users file. A fallback-password session
  under OIDC + `PASSWORD` stays and expires after `FALLBACK_SESSION_HOURS`, as before. The issuer
  and client are recorded on OIDC sessions from 5.1 on; a session opened by 5.0 records neither,
  so it is only held to "OIDC is still configured", and upgrading signs nobody out.
- **Sign-out:** `/AppShield/logout` ends the gate session. If the provider advertises an
  `end_session_endpoint`, the browser is sent there too, so the provider session ends as well,
  and it comes back to `/AppShield/logged-out`. If the session's ID token no longer verifies
  against the provider's current keys, the hint is left out and the provider asks the user to
  confirm, instead of answering with an error. Without a provider logout endpoint, the user lands
  on a "Signed out" page that says the provider session may remain. Cross-site sub-resource
  requests to logout are refused.
- **`LOGOUT_REDIRECT_URL`:** ending the provider's session is not always enough. When the
  provider delegates to another login (Dex with an Authelia or LDAP-portal connector), that login
  keeps its own session, Dex cannot end it, and the next visit signs the user straight back in, so
  sign-out looks like it does nothing. Set `LOGOUT_REDIRECT_URL` to that login's own logout, for
  example `https://local-auth.example.com/logout`, and the gate sends the browser there (302)
  instead of showing the "Signed out" page: on `/AppShield/logged-out` when the provider hands the
  browser back, and on `/AppShield/logout` when the sign-out stays local (password session, no
  `end_session_endpoint`, provider unreachable). The gate session and cookies end exactly as
  without it. It is not reached when the provider ends the sign-out on its own confirmation page
  (an ID token it can no longer verify: see above), since the browser never comes back.
- **Back-channel logout:** a provider that supports Back-Channel Logout 1.0 POSTs a signed logout
  token to `/AppShield/sso/backchannel-logout`. The gate checks the signature, issuer, audience
  and event, and that there is no nonce, then ends the matching sessions: by `sid`, or by `sub`
  when the token has no `sid`. One sign-out then ends every app.
- **Revocation API:** `POST /AppShield/sessions/revoke` lets the backend end sessions that are
  already in flight, for example after an account is deleted. It needs
  `IDENTITY_ASSERTION_SECRET`; without it the endpoint answers 501. Authenticate with an HS256
  JWT signed with that secret: `iss=appshield-backend`, `aud=appshield-control`, and `iat`/`exp`
  no more than 300 s apart. Use a different audience from the identity assertions, so that an
  assertion found in a log can never revoke sessions.

  ```
  {"user": "alice"} | {"sub": "…"} | {"all": true}     optional "except": "<session id>" or ["…"]
  → 200 {"revoked": 2}
  ```

## Machine access: the OAuth 2.1 broker

Set `OAUTH_RESOURCE` to the URL of the path machines call, for example
`https://app.example.com/mcp`. The gate then runs a small OAuth 2.1 authorization server. Clients
such as claude.ai or n8n authorize **as the SSO user**, then call that path with a Bearer token:

- **Discovery:** `/.well-known/oauth-protected-resource` (RFC 9728) and
  `/.well-known/oauth-authorization-server`. An unauthenticated call to the resource gets a
  `WWW-Authenticate` pointing at the first.
- **Client registration:** Dynamic Client Registration, or manual clients created at
  `/AppShield/oauth`, an operator page that needs a session.
- **Flow:** authorization code with PKCE, plus refresh tokens. Access tokens last 1 h and refresh
  tokens 90 days, capped at a year.
- **Scope:** `OAUTH_SCOPE` (default `access`) is the scope the resource advertises.
- **Storage:** signing key, clients and grants live in `OAUTH_DATA_DIR` (default
  `/data/oauth`). Keep it persistent: a lost key invalidates every token.

The broker requires OIDC, because a token is issued on behalf of an SSO account. The OAuth
issuer is the first `PUBLIC_URL`, so don't change it once clients exist.

## Platform integration

A platform that runs many gated apps should give each gate a client of its own, so that every
app has its own redirect URIs, back-channel logout URI, secret and policy at the provider. The
gate takes that client like any other: `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`,
`OIDC_CLIENT_SECRET` and `PUBLIC_URL` (every address the app is served at). How the client gets
registered is the platform's business. Dynamic Client Registration (RFC 7591) is the standard
way, done by a trusted component that holds the registration credential, never by the gate.
The client to register is:

| Field | Value |
|---|---|
| `redirect_uris` | each `PUBLIC_URL` origin + `/AppShield/sso/callback` |
| `post_logout_redirect_uris` | each origin + `/AppShield/logged-out` |
| `backchannel_logout_uri` | an address the provider can POST to + `/AppShield/sso/backchannel-logout` |
| scopes | `openid profile email`, plus `groups` where the provider has it (then set `OIDC_SCOPES`) |

Maison and the mesh template that Yundera and NSL.SH boxes run do this against
[mesh-router-auth](https://github.com/NSL-SH/mesh-auth)'s DCR endpoint, which registers the
clients in Dex. Up to 4.x the gate could ask a registrar for its client itself
(`OIDC_REGISTRAR_URL`); 5.0 removed that mode.

## Limits

- **One replica.** Sessions and broker state are files under `/data`, held in memory. Run a
  single instance per app, with `/data` persistent and writable by the container user (65534 by
  default).
- **HTTP/1.1 to the backend; no gRPC.** Websockets, SSE, long-poll and unbuffered streaming
  work. Timeouts and buffering are tunable (`PROXY_*`, `CLIENT_MAX_BODY_SIZE`).
- **One backend per gate.**
- **No built-in rate limiting.** A failed password login takes a constant 2 s, and that is the
  only throttle.
- **Gates sharing a host** (`http://192.168.1.10:20000` and `:20001`) keep separate sessions as
  long as their `APP_NAME`s differ, since 4.2. Browsers don't separate cookies by port, so each
  gate's cookie still reaches its siblings, which ignore it. Before 4.2 they overwrote each other.

## More

- [docs/configuration.md](docs/configuration.md): every environment variable
- [docs/architecture.md](docs/architecture.md): how a request flows through the code
- [docs/recipes.md](docs/recipes.md): Caddy, Traefik and nginx in front; Keycloak, Authentik,
  Authelia, Dex and Google clients
- [docs/upgrading.md](docs/upgrading.md): upgrading from 4.x, 3.x or 2.x

## Building

```bash
go test -race ./...
docker build -t appshield:dev .
```

GitHub Actions publishes `ghcr.io/nsl-sh/appshield` for `linux/amd64` and `linux/arm64` on every
`v*` tag. Pin a version in your compose files.

License: MIT.
