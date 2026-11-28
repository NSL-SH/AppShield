# Upgrading

## 5.0 → 5.1

Nothing is required. Sessions carry over, and every 5.0 configuration boots unchanged.

- **`LOGOUT_REDIRECT_URL`** (new, optional) sends the browser to a URL of your choice at the end
  of a sign-out instead of the "Signed out" page, typically the logout of an upstream login
  behind your provider (`https://local-auth.example.com/logout`). An invalid value refuses the
  boot.
- **Sessions follow the configured sign-in methods.** At boot the gate drops sessions whose method
  is gone: OIDC sessions when OIDC is no longer configured, password sessions when no password or
  users file is. 5.0 already refused such password sessions at their next request; OIDC sessions
  used to keep working after SSO was turned off, and no longer do. New OIDC sessions record their
  issuer and client id, and lose their validity if either changes. Sessions written by 5.0 record
  neither and are kept while OIDC stays on, so the upgrade itself signs nobody out. The boot log
  has one new line, `[session] dropped N session(s) …`.

## 4.x → 5.0

5.0 removes **registrar mode**. A gate gets its OIDC client only from the environment now, like
any relying party. Nothing else changes: password mode, static OIDC, `OIDC_INTERNAL_ISSUER_URL`,
back-channel logout, the fallback password, the "Sign-in is starting up" page and the OAuth
broker behave as in 4.2, and sessions carry over.

### Registrar mode is gone

A non-empty `OIDC_REGISTRAR_URL` **refuses the boot**, with a message saying what to set. (A
refusal rather than a warning: the gate would otherwise fall back to a password nobody knows,
while its operator believes it is on SSO.) An empty one, as `${OIDC_REGISTRAR_URL:-}` comes out
on a box without SSO, is ignored.

To migrate a gate, register it as a confidential client at the provider, once per gate:

| Field | Value |
|---|---|
| Redirect URIs | each public origin + `/AppShield/sso/callback` |
| Post-logout redirect URIs | each origin + `/AppShield/logged-out` |
| Back-channel logout URI | an address the provider can POST to + `/AppShield/sso/backchannel-logout` |

Then replace `OIDC_REGISTRAR_URL` with:

```yaml
      OIDC_ISSUER_URL: https://auth.example.com
      OIDC_CLIENT_ID: myapp
      OIDC_CLIENT_SECRET: "…"                     # or OIDC_CLIENT_SECRET_FILE
      PUBLIC_URL: https://myapp.example.com       # every address, comma-separated; the first is canonical
      OIDC_SCOPES: openid,profile,email,groups    # registrar mode asked for groups by default; static mode does not
      # OIDC_INTERNAL_ISSUER_URL: http://dex:5556  # what the registrar's internal_issuer_url used to give
```

- **`groups` is no longer requested by default.** Registrar mode added it. A gate with
  `OIDC_REQUIRED_GROUPS` needs it in `OIDC_SCOPES`, or every login is refused (the boot log warns).
- **Redirect hosts come from `PUBLIC_URL` alone.** The registrar's list of hosts used to replace
  the configured ones; now a request on a host that is not in `PUBLIC_URL` is sent through the
  first one.
- **The "This box isn't set up yet" variant of the unavailable page is gone.** Its setup link came
  from the registrar. The "Sign-in is starting up" page remains.
- On a Yundera/NSL.SH box nothing has to be done by hand: Maison registers a client for each store
  app over the auth stack's DCR endpoint and writes the four variables into the app's env, and
  the mesh template does the same for its own gates.

### `/nhl-auth/` aliases removed

The pre-4.0 paths (`/nhl-auth/login`, `/nhl-auth/oidc/callback`, `/nhl-auth/backchannel-logout`,
…) are no longer answered. They now go to the backend like any other path, behind
authentication. Update any redirect URI still registered at a provider under `/nhl-auth/`, and any
service still calling `/nhl-auth/sessions/revoke`, to the `/AppShield/` names in the 3.x → 4.0
table below. `ALLOWED_PATHS=nhl-auth` is accepted again.

### Other removals

- `REDIRECT_HOST_SUFFIXES` (and the `<APP_NAME>-<suffix>` hosts it derived) only warns now. List
  the addresses in `PUBLIC_URL`. `APP_NAME` stays: it names the session cookie and is the `aud`
  of identity assertions.
- The CasaOS mentions in messages are gone. `CREDENTIAL_VALIDATE_URL` still warns, and still
  refuses the boot when it was the only authentication.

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

In 4.x every `/nhl-auth/` path kept working as an alias, served in place. 5.0 removed the
aliases.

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
