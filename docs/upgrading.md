# Upgrading

## 4.1 → 4.2

No change is required, and nobody is logged out.

- **The session cookie has a name per gate:** `appshield_session_<8 hex>`, derived from
  `APP_NAME`. Gates on one host and different ports no longer overwrite each other's sessions. A
  4.1 `appshield_session` cookie is still read, and it is cleared on sign-out. To keep a fixed
  name, set `SESSION_COOKIE_NAME`.
- **`USERS_FILE`** adds several bcrypt accounts in htpasswd format, alone or beside `PASSWORD`.
- The revocation API's `{"user": "…"}` also matches `USERS_FILE` sessions.
- **The OAuth issuer survives a change of primary address.** A gate with `OAUTH_RESOURCE`
  used to refuse to start when its first `PUBLIC_URL` moved. It now keeps the issuer recorded
  in `OAUTH_DATA_DIR/issuer` as long as that origin is still listed, so existing tokens and
  clients stay valid. It still refuses when the old origin is gone.

## 4.0 → 4.1

- **A gate with no authentication no longer runs open.** It generates a password into
  `/data/password` and logs it. Set `AUTH_MODE=none` to keep an intentionally open gate open.
  If `/data` is not writable, the gate refuses to start and says so.
- **OIDC + `PASSWORD` is now a fallback instead of a warning.** In 4.0 a password next to OIDC was
  ignored. Now it is accepted while SSO is unavailable, for sessions of `FALLBACK_SESSION_HOURS`.
  Remove `PASSWORD` from an OIDC gate if you do not want a break-glass key.
- `PASSWORD` alone is enough; `USER` defaults to `admin`. `PASSWORD_FILE` is new.
- The login form now shows its "invalid username or password" message. It never did before,
  because of a parameter mismatch.

## 3.x → 4.0

Most deployments need **no change**. A 3.x compose file that uses `OIDC_REGISTRAR_URL` or
`USER`/`PASSWORD` boots and behaves the same under 4.0, with one exception: `OAUTH_RESOURCE`
without OIDC no longer boots (see "Behaviour changes" below). Check the boot log for warnings.

### New

- **Bring your own OIDC provider:** set `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`,
  `OIDC_CLIENT_SECRET[_FILE]` and `PUBLIC_URL`. No registrar is needed.
- **Scopes and claims:** `OIDC_SCOPES`, `OIDC_USERNAME_CLAIM` and `OIDC_GROUPS_CLAIM` (a dotted
  path, which handles `realm_access.roles`).
- **`PUBLIC_URL`:** states the public origins outright. When set, it takes precedence over
  `APP_NAME` + `REDIRECT_HOST_SUFFIXES`.
- **`TRUSTED_PROXIES`:** see "Behaviour changes".

### Paths moved under `/AppShield/`

| 3.x | 4.0 |
|---|---|
| `/login` (GET), `/nhl-auth/login` (POST) | `/AppShield/login` |
| `/nhl-auth/logout` | `/AppShield/logout` |
| `/nhl-auth/logged-out` | `/AppShield/logged-out` |
| `/nhl-auth/sessions/revoke` | `/AppShield/sessions/revoke` |
| `/nhl-auth/oidc/login` | `/AppShield/sso/login` |
| `/nhl-auth/oidc/callback` | `/AppShield/sso/callback` |
| `/nhl-auth/backchannel-logout` | `/AppShield/sso/backchannel-logout` |

**Every `/nhl-auth/` path keeps working** as a permanent alias. It is served in place, not
redirected, so you don't have to update a redirect URI registered at a provider or a service
that calls the revocation API. Use the new names in new configuration.

In registrar mode the gate now registers the new callback and logout paths, and the registrar
updates the existing client. If that update fails, the provider still holds the old URIs, and
the alias keeps those working.

**`/login` is no longer a gate path.** It reaches the backend now, still behind
authentication. A bookmark to `/login` lands on the app, which challenges an anonymous user as
usual. `ALLOWED_PATHS=login` is now accepted and exempts the backend's own `/login`.

The whole `/AppShield/` prefix is now reserved even without the broker. In 3.x, with the broker
off, those paths went to the backend.

### Behaviour changes

- **Forwarding headers are trusted only from private addresses by default**
  (`TRUSTED_PROXIES=private`). A gate behind a reverse proxy on a Docker network is unaffected.
  If your proxy reaches the gate from a public address, list that address. Otherwise cookies
  lose `Secure` and redirects use the wrong scheme.
- **`X-Forwarded-Host` to the backend** now carries the proxy's public host, the same one the
  gate uses for its redirects. In 3.x it was always the `Host` header. `Host` itself is
  unchanged.
- **`X-Real-IP` to the backend** is now the client behind the trusted proxies. In 3.x it was the
  proxy's own address.
- **`OAUTH_RESOURCE` requires OIDC.** Without OIDC it used to boot and then fail every
  authorization; now it refuses to start.

### Removed

| Setting | What to do |
|---|---|
| `MCP_OAUTH_RESOURCE` | Rename it to `OAUTH_RESOURCE`. Set alone, it now only warns, and the broker stays off. |
| `OAUTH_LEGACY_SWEEP` | Delete the 2.x broker directories by hand, after any rollback window: `rm -rf /data/oauth/{AccessToken,Session,Grant,Interaction,DeviceCode}`. 3.x and 4.0 never read them. |

The 2.x leftovers have also gone from the repository: `nginx.conf`, `entrypoint.sh`,
`auth-service/` and `Dockerfile.v2`. A 2.x image can no longer be built from this tree.

## 2.x → 3.x

- `AUTH_HASH`, `AUTH_HASH_MODE` and `AUTH_HASH_FILE` were removed. A gate whose only protection
  was the hash refuses to boot.
- The image went from nginx + Node (589 MB) to a static binary on `scratch` (~14 MB). It runs as
  uid 65534 by default. A mounted `/data` that only root can write needs `user: "0:0"` or a
  `chown`.
- Sessions, OAuth clients and the signing key carry over unchanged.
