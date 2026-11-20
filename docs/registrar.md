# The registrar protocol

The registrar gives a gate **zero-configuration SSO**. With `OIDC_REGISTRAR_URL` set, the gate
holds no client credentials. On its first login it asks the registrar for a client and receives
an id, a secret and an issuer. Any platform can implement this protocol to offer the same thing.

This page has two parts. The `POST /register` contract below is the protocol, and it is all a
gate relies on. The way a registrar decides who is calling, and which hosts that caller may
claim, is up to each implementation. "Trust" describes how the reference implementation,
[mesh-router-auth](https://github.com/NSL-SH/mesh-auth) (Dex backend), does it.

With your own identity provider you do not need any of this: use `OIDC_ISSUER_URL`
([configuration.md](configuration.md)).

## Trust (reference implementation)

The registrar has to know **which app is calling** without the app holding a credential. The
reference implementation attests the caller from the network. It takes the TCP source address
of the request, does a reverse-DNS (PTR) lookup on the shared Docker network to get the caller's
**container name**, and uses that name as the `client_id`. A gate cannot claim to be another
app, because it cannot choose its own source address.

Consequences for deployments:

- The gate container must be named after the app's public subdomain, so that `myapp` serves
  `myapp-alice.example.com`. A gate called `myapp-proxy` registers callbacks for a host nobody
  routes to.
- The registrar must be reachable only on the internal network.

An implementation may attest differently (mTLS, a platform-issued token), as long as a caller
can only ever obtain its own client.

## `POST /register`

The gate calls this lazily, on the first `/AppShield/sso/login`, because the redirect URI
depends on the public host and only a real request carries it. It calls again whenever the
provider stops answering its discovery document. The call must be **idempotent**: the same
caller gets the same client and secret back, with its redirect URIs updated to match the
request.

Request (`Content-Type: application/json`):

```json
{
  "callback_path":           "/AppShield/sso/callback",
  "post_logout_path":        "/AppShield/logged-out",
  "backchannel_logout_path": "/AppShield/sso/backchannel-logout",
  "redirect_uris":           ["https://myapp-alice.example.com/AppShield/sso/callback"]
}
```

| Field | Meaning |
|---|---|
| `callback_path` | The gate's callback **path**. The registrar supplies the hosts: the set of hostnames an app is served under is a property of the deployment, not something the app can work out. |
| `post_logout_path` | Optional. Registered as `post_logout_redirect_uris` on the same hosts. |
| `backchannel_logout_path` | Optional. Registered as the client's back-channel logout URI. The reference registrar uses `http://<client_id><path>` on the internal network, because the provider POSTs there server-to-server. |
| `redirect_uris` | The gate's own guess at its callback URLs, for registrars that predate `callback_path`. A registrar that understands `callback_path` must ignore it. |

Success, `200`:

```json
{
  "client_id":                 "myapp",
  "client_secret":             "…",
  "issuer_url":                "https://auth-alice.example.com",
  "internal_issuer_url":       "http://dex:5556",
  "redirect_uris":             ["https://myapp-alice.example.com/AppShield/sso/callback",
                                "https://alice.example.com/AppShield/sso/callback"],
  "post_logout_redirect_uris": ["…"]
}
```

| Field | Required | Meaning |
|---|---|---|
| `client_id`, `client_secret` | yes | The client the gate will use |
| `issuer_url` | yes | The public issuer. It is the `iss` of every token and where the browser is sent. |
| `internal_issuer_url` | no | The same issuer on an internal address. The gate sends its own discovery, token and JWKS requests to the same path under it, which keeps them on the box. If it does not answer, the login fails; the gate does not quietly fall back to the public issuer. |
| `redirect_uris` | no | The authoritative callback list. The gate adopts these hosts as its public origins. This is how an app learns it is also served on a bare root domain. If the field is missing, the gate keeps its own guess. |
| `post_logout_redirect_uris` | no | Informational |

Not available yet, `503`:

```json
{"error": "login_unavailable", "setup_url": "https://setup.example.com/"}
```

This means the registrar works but has no provider to register with yet. A box that nobody has
claimed has no login method, so this is a normal state, not a fault. The gate shows a
self-refreshing "sign-in is starting up" page. With an absolute `http(s)` `setup_url` that
carries no credentials, the page reads "this box isn't set up yet" and links there.

Any other non-2xx status is a failure. The gate logs the body, shows the same page, and retries
after 5 s. Upstream error text is never shown to the browser.

## Logout wiring

The provider must be able to verify the gate's `id_token_hint` and its post-logout redirect
URIs. It also needs to reach the back-channel URI if it sends logout tokens. With Dex, RP-Initiated
and Back-Channel Logout both need a Dex build that has them and `DEX_SESSIONS_ENABLED=true`.
Without that, logout degrades to the gate's own session only.
