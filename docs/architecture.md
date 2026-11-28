# Architecture

AppShield is one Go process: an HTTP server that either answers a request itself or
reverse-proxies it to a single backend. It has two dependencies, `coreos/go-oidc` and
`golang.org/x/oauth2`. Everything else uses the standard library.

```
              TLS proxy (Caddy, Traefik, …)
                          │  HTTP, X-Forwarded-*
                          ▼
┌──────────────────────── appshield ───────────────────────┐
│ router ─┬─ /health ─────────────────────────────── 200 OK │
│         ├─ /AppShield/… ─┬─ gate mux (authn, oidcrp)      │
│         │                └─ broker (OAuth 2.1), if on     │
│         ├─ bypass rule ──────────────────── proxy ──────┐ │
│         └─ everything else ── authn ── identity ─ proxy─┤ │
└─────────────────────────────────────────────────────────┼─┘
                                                          ▼
                                                       backend
```

## Packages

| Package | Role |
|---|---|
| `cmd/appshield` | Boot: load the config, print the banner, wire everything, shut down gracefully |
| `config` | Turns the environment into a validated, immutable `Config`. Every refuse-to-boot rule lives here. |
| `routes` | The list of gate paths |
| `forwarded` | `TRUSTED_PROXIES`: removes forwarding headers that came from an untrusted peer, and resolves the real client IP |
| `router` | Decides, in an explicit and tested order, which handler serves a path |
| `authn` | The gate decision (bearer token → session → challenge), the password form, logout and the revocation API |
| `oidcrp` | The OIDC relying party: discovery, login, callback, RP-initiated and back-channel logout |
| `session` | File-backed session store, with debounced writes and a periodic sweep |
| `identity` | Strips every managed identity header, then sets the gate's own, plus the signed assertion |
| `broker` | The OAuth 2.1 authorization server behind `OAUTH_RESOURCE`, with file-backed clients and grants |
| `jose` | RS256 JWS and JWK for the broker. This is the only cryptography the binary does itself. |
| `proxy` | `httputil.ReverseProxy`: DNS resolved on every dial, websockets, unbuffered streaming, `Location` rewriting |
| `web` | The login, 403 and "sign-in unavailable" pages, embedded in the binary |

## One request

1. **Trust.** The router calls `forwarded.Sanitize`. If the TCP peer is not in
   `TRUSTED_PROXIES`, its `X-Forwarded-*`, `X-Real-IP` and `Forwarded` headers are deleted.
   From here on, any code that reads them can rely on them.
2. **Match**, in this order:
   1. `/health`
   2. `/AppShield/…`: the broker for its own prefixes when it is enabled, otherwise the gate.
      The prefix is reserved even with the broker off.
   3. Broker discovery documents, when the broker is enabled
   4. The OAuth-protected path. It outranks bypasses, so a Bearer-protected resource can never
      be opened by an `ALLOWED_PATHS` rule.
   5. Bypass rules
   6. Everything else is gated
3. **Gated:** `authn.Authenticate` accepts a broker Bearer token, then a session cookie. If
   neither is present, it challenges the caller: an RFC 9728 `WWW-Authenticate` on the
   OAuth-protected path, a redirect to SSO or to the login form otherwise. A session that fails
   `OIDC_REQUIRED_GROUPS` gets a 403.
4. **Identity:** `identity.Apply` clears the whole managed header set and writes the gate's
   answer. Bypassed routes and no-auth mode get the clear without the write.
5. **Proxy:** the request goes to `BACKEND_HOST:BACKEND_PORT` with `Host` preserved. The proxy
   sets `X-Forwarded-Host` to the same public host the gate used for its own redirects.

## OIDC credentials

`oidcrp.Client.ensure` produces a `registration` from the configured client: client id, secret,
issuer, discovered provider, verifier and a back-channel HTTP client. Discovery runs on the
first login, not at boot, so a gate starts while its provider is still down. Failures are
remembered for 5 s. Before each login the gate checks that the provider still serves its
discovery document. If it does not, the registration is forgotten and discovery is redone on the
next login. The redirect URI is built from the request's origin when it is one of `PUBLIC_URL`,
and from the first `PUBLIC_URL` otherwise.

A back-channel client is built when `OIDC_INTERNAL_ISSUER_URL` is set. It sends only the gate's own calls to that address,
for every URL under the issuer. Every URL string, and so every `iss` check and browser redirect,
stays public.

## State on disk

All state lives under `/data`, so a single volume covers it:

| Path | Content |
|---|---|
| `sessions.json` | Gate sessions: password-hash binding, OIDC `sub`/`sid`/claims, ID token, and (5.1+) the issuer and client id that opened them |
| `oauth/jwks.json` | Broker signing key (mode 0600). If it exists but cannot be read, the gate refuses to boot rather than rotate it. |
| `oauth/<Model>/<id>.json` | Broker clients, refresh tokens, codes and requests, swept every 30 min |

Both formats are unchanged since 2.x, so an upgrade logs nobody out and keeps every OAuth client.
