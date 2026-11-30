# Study: AppShield on its own, and in a Maison stack without NSL.SH or Yundera

Status: brainstorm, 2026-11-20. The docs quick wins and the checks in
[section 7](#7-checks-run-on-2026-11-20) were done the same day. Implemented afterwards (unstaged, not
yet released):

- AppShield 4.2: a cookie name per gate (M1), `USERS_FILE` and `docs/recipes.md` (section 4), and an
  OAuth issuer that survives a change of primary address.
- YunderaAppStore: the 48 gates pinned to 4.2.0 with `PUBLIC_URL: "${APP_URLS:-}"` (B1), and credential
  notes that read right with or without SSO.
- Maison: `prompt: false` credentials are shown on first open when the box has no SSO (M2), and
  `app-env.md` documents SSO (M5).

Decided: one password per app is the bare-Maison default (M3, option A). The registrar
(mesh-auth, R1/R2) is out of scope.

Superseded since: 5.0 removed registrar mode, the `/nhl-auth/` aliases and
`REDIRECT_HOST_SUFFIXES` ([upgrading.md](../upgrading.md)). Every gate in YunderaAppStore is on
5.1.1 static OIDC, with a client Maison registers from the app's `x-compose-app.oidc`. What this
study says about the registrar, `OIDC_REGISTRAR_URL` or `REDIRECT_HOST_SUFFIXES` describes 4.x.

## The question

AppShield began as the gate in front of every app on a Yundera box. We want it to be useful on its own.
That means three cases:

1. **Standalone.** Someone wants a login and password in front of a service, or wants to put their own
   Keycloak, Authentik, Authelia or similar in front of it. The README should be enough to do this, and
   nothing in it should need NSL.SH or Yundera.
2. **Maison on its own** (no mesh template, no auth stack). A store app that ships an AppShield gate
   should work by default and stay secure.
3. **Maison with the user's own IdP** (say a local Keycloak). The user configures it once in Maison or
   its env, and every gated store app uses it. The gate should stay useful, not become a hurdle to work
   around.

## Short answer

- **The binary is already generic.** It has no Yundera or NSL.SH code path. Static OIDC (4.0), the
  fail-closed password (4.1) and `TRUSTED_PROXIES` cover case 1 for a single app. What's left there is
  naming, docs, and two features that would make "just add a password" easy for more than one person.
- **Case 2 works but has rough edges.** Every app gets its own generated password, and the password is
  hidden in the tile menu. In ports mode (Maison's default without a domain), **gates on the same IP
  overwrite each other's session cookie**. This was reproduced on holyhorse (section 7).
- **Case 3 is where the coupling lives.** The coupling isn't in the binary. It's in how a gate gets an
  OIDC client: either a registrar (only Dex, with Yundera host conventions) or one client shared by every
  app (wrong redirect hosts, one back-channel URI, one secret spread across all apps). The fix is to make
  the **registrar** the extension point and make **Maison** the authority on an app's hosts.

## 1. What's in the binary today

### Already generic

| Area | State |
|---|---|
| Auth modes | Password, static OIDC (`OIDC_ISSUER_URL` + your own client), registrar OIDC, `AUTH_MODE=none`. They're exclusive and validated at boot. |
| Fail closed | With nothing configured, the gate generates a password. Running open needs an explicit `AUTH_MODE=none`. |
| IdP neutrality | Only standard OIDC: discovery, PKCE code flow, ID token, RP-initiated and back-channel logout. The README has notes for Keycloak, Authentik, Authelia, Dex and Google. |
| Proxy neutrality | Plain HTTP behind any TLS proxy. `TRUSTED_PROXIES` defaults to `private`. |
| Identity out | Authelia/Traefik `Remote-*` and oauth2-proxy `X-Forwarded-*` / `X-Auth-Request-*` headers, plus an optional signed assertion |
| Pages | `web/*.html` carry no Yundera or NSL.SH branding |

### Couplings and leftovers

| # | Where | What | Effect outside Yundera |
|---|---|---|---|
| C1 | `README.md` quick starts | `image: ghcr.io/yundera/appshield:4.0.0`. 4.1.0 exists only at `ghcr.io/nsl-sh/appshield`. "Building" still says `ghcr.io/yundera`. | A newcomer copies a stale image from the wrong org |
| C2 | `go.mod` / git remote | Module `github.com/yundera/appshield`. The remote is still `Yundera/AppShield`, and the org move relies on GitHub's redirect. | Cosmetic, but it signals "Yundera internal" |
| C3 | README intro, "Running inside a Yundera mesh" | The positioning leads with Yundera. The registrar is introduced as "Yundera's auth-registrar". | It reads as a platform component with a standalone mode, not the other way round |
| C4 | `config.go` registrar mode | Hosts are derived as `<APP_NAME>-<suffix>` from `REDIRECT_HOST_SUFFIXES`, the NSL.SH **dash** form. The default scopes add `groups` because the registrar's IdP is Dex. | The dash form is being deprecated (#971). Dot names, aliases, ports mode and Maison's `external` url-template aren't expressible. |
| C5 | registrar trust model (`docs/registrar.md`) | The caller is attested by a PTR lookup of its container name on a shared Docker network. So the gate's container name has to equal the public subdomain. | Fine inside Docker. It's a deployment convention, not a protocol property, and the doc mixes the two. |
| C6 | `/nhl-auth/*` aliases, `CREDENTIAL_VALIDATE_URL` messages naming the CasaOS bridge | Pre-4.0 Yundera history | Harmless. Could move to `upgrading.md` and be dropped in 5.0. |
| C7 | Password mode | One `USER` and one password per gate | "A login in front of my service" for a household or a team means sharing one password |
| C8 | Integration shape | Reverse proxy only: the gate is the hop in front of the backend | People with Traefik or Caddy usually expect a `forward_auth` endpoint, not another container in the path |

C1–C3 and C6 are docs and naming. C4 and C5 are the real design point, covered in section 3. C7 and C8 are
features that would make case 1 easier.

## 2. Maison on its own (no auth stack)

On a bare Maison install `.env.app` has no `OIDC_*`. The store gate (for example
`YunderaAppStore/Apps/ActualBudget`) interpolates them empty, and `PASSWORD: ${APPSHIELD_PASSWORD:-}`
comes from a Maison secret (`password:24`). So the gate runs in password mode with a per-app random
password. That's the design from 4.1, and it holds: **nothing is ever open by accident.**

What's wrong with it:

| # | Finding | Detail |
|---|---|---|
| M1 | **Cookie collision in ports mode** | Without `APP_DOMAIN`, Maison uses `ports`: every app is `http://<ip>:<port>`. Cookies ignore the port (RFC 6265), and every gate names its cookie `appshield_session` (`internal/session/session.go`). Signing in to app B overwrites app A's cookie, and app A then sees an unknown session and asks again. **Reproduced** (section 7, T1). Fix: a cookie name per gate, for example `appshield_session_<hash of APP_NAME or canonical origin>`, or a `SESSION_COOKIE_NAME` setting. Sessions would still leak *to* the other gates, which can't read them. |
| M2 | The password is hidden | The credential is `prompt: false`, so it shows only in the tile menu, because behind SSO nobody needs it on the first click. Without SSO it's the *only* way in, and the user gets a login form with no hint. Maison knows whether `OIDC_*` is set, so it could prompt only when there's no SSO (`prompt: no-sso`, or decided by Maison), or the gate's login page could say "the password is in Maison, on the app's tile". |
| M3 | N apps, N passwords | It works, but it's tiring. The options are below. |
| M4 | Plain HTTP | Ports mode has no TLS, so the password crosses the LAN in clear. That's acceptable for the "trusted network" Maison's README already requires. Say so. |
| M5 | Maison docs didn't mention SSO | `maison/docs/app-env.md` listed what `.env.app` carries but none of the `OIDC_*` keys. Only the mesh template's `ensure-maison-stack.sh` documented the bring-your-own path. **Fixed 2026-11-20:** `app-env.md` now has a "Single sign-on for gated apps" section. |

Options for M3, from cheapest to most work:

- **A. Keep one password per app.** Fix M1 and M2 and stop there. It's the honest minimum.
- **B. One box-wide gate password.** Maison writes a `GATE_PASSWORD` into `.env.app`, and a store gate uses
  `${APPSHIELD_PASSWORD:-${GATE_PASSWORD}}`. One credential to remember. Compromising one app's env
  reveals the key to every app, but on a single-user home box that's close to the reality anyway.
- **C. "Single sign-on" as a store app.** Package what the mesh template's `auth` stack does (Dex +
  Authelia or local accounts + the registrar) as a Maison app. When it's installed, Maison writes
  `OIDC_REGISTRAR_URL` into `.env.app` and the apps switch to SSO on their next start (stop + start
  re-injects the env). This reuses everything that exists today, keeps bare Maison lean, and gives case 2
  a real upgrade path. It's the most interesting option.
- **D. Maison as the IdP.** Rejected. Maison deliberately has no login and holds the Docker socket, and
  turning it into an identity provider inverts its security model.

## 3. Maison with the user's own IdP

### What exists today

`ensure-maison-stack.sh` (mesh template) passes `OIDC_ISSUER_URL` / `OIDC_CLIENT_ID` /
`OIDC_CLIENT_SECRET` from the stack's `.env` into `.env.app`, and every store gate forwards them. That's a
**single client shared by every app**. The gate is in static mode, and with no `PUBLIC_URL` its hosts come
from `APP_NAME` + `REDIRECT_HOST_SUFFIXES: ${APP_HOST_SUFFIXES}`.

It technically boots, but:

| # | Problem |
|---|---|
| B1 | **Hosts.** `APP_HOST_SUFFIXES` covers only the `{name}-<suffix>` form (`routing.md` says so). For a request on a host the gate doesn't know (a dot name, which is the new default, an alias, ports mode, an `external` template), the gate uses its canonical dash host for the callback. Login still works, but the user lands on a different URL. Once dash names are gone this becomes a hard failure. **Confirmed** (section 7, T3). |
| B2 | **Registration toil.** One client means the user adds every app's callback, post-logout URI and so on in Keycloak by hand, and does it again for each new app or domain. |
| B3 | **Back-channel logout.** A client has a single back-channel URI, so one-logout-ends-all can't work across apps. |
| B4 | **Shared secret.** Every app's `.env` holds the same client secret. A hostile store app can run code flows as the shared client. That gets it nothing it couldn't get as itself, but it removes per-app revocation and per-app audit at the IdP. |
| B5 | **Per-app policy** lives only in the gate (`OIDC_REQUIRED_GROUPS`). The IdP can't express "app X only for group Y", because it sees one client. |
| B6 | **Not reachable on bare Maison.** It exists only through the mesh template script. A plain Maison user would have to discover the `.env.app` keys on their own. |

The quick fix for B1, worth doing whatever else we choose: store gates take **`PUBLIC_URL: ${APP_URLS}`**,
which Maison already resolves for every routing mode, aliases included. `REDIRECT_HOST_SUFFIXES` becomes a
legacy fallback. That's a store sweep and nothing else: 4.1.0 already accepts `PUBLIC_URL` alongside
registrar mode, and the registrar's list replaces it after the first registration (section 7, T4). The
gate then keeps the user on the host they came in on. The user still has to register every one of those
callbacks on the shared client (B2).

### Separate the two facts the gate needs

A gate needs two things from its environment, and today one component supplies both:

1. **An OIDC client:** id, secret and issuer, registered at *some* IdP.
2. **Its own public hosts,** to build redirect URIs and to have them registered.

The registrar computes (2) from its own static `REDIRECT_HOST_SUFFIXES` / `REDIRECT_DOT_SUFFIXES` /
`ROOT_CLIENT_ID`, which duplicates what Maison knows exactly from the app's routes, aliases and
`APP_URLS`. That duplication is C4. It's also why the registrar has to know about root-app bare hostnames.

### Options

| | Mechanism | Covers BYO Keycloak | Cost | Notes |
|---|---|---|---|---|
| **R0** | Shared static client (today) + `PUBLIC_URL: ${APP_URLS}` + documentation | Yes, with B2–B5 | Store sweep + docs | The floor. Good enough for "I have Keycloak and three apps". |
| **R1** | **Registrar with pluggable IdP backends.** Keep the protocol in `registrar.md` as it is, and give the registrar backends: `dex` (today), `keycloak` (admin REST, or DCR with an initial access token), `authentik` (API token), `zitadel` (management API), `dcr` (generic RFC 7591), and `static-list` (Authelia: write a clients file and restart). The registrar holds the IdP admin credential, so apps never see it. | Yes, per-app clients: fixes B2–B5 | Medium: a backend per IdP | The protocol already exists and AppShield doesn't change at all. One trusted component owns IdP write access. |
| **R2** | R1, with **hosts supplied by Maison.** The registrar doesn't compute hosts. It asks Maison (an internal endpoint, "routes of the app owning container X"), or Maison pushes them. Attestation stays PTR, or becomes "Maison says container X belongs to app Y". | Yes | R1 + a Maison API | Removes the dash/dot/root-app logic from the registrar. One source of truth for routing. |
| **R3** | Gate does **RFC 7591 DCR itself** (`OIDC_REGISTRATION_ENDPOINT` + `OIDC_INITIAL_ACCESS_TOKEN` in `.env.app`) | Only IdPs with open DCR | Small in the gate | **Rejected as the default.** Every app would hold a token that creates arbitrary clients with arbitrary redirect URIs. Keycloak confirms this: with an initial access token it accepts any redirect host (section 7, T5). Behind a registrar (R1's `dcr` backend) the same mechanism is safe, because the registrar constrains the hosts. |
| **R4** | Central gate: one AppShield client at the IdP, and app gates trust it | Yes | Large | This means building an IdP (that's what Dex already is in the Yundera stack). Rejected. |

**Suggested direction: R0 now, R1 then R2.**

- R0 fixes the hosts bug and documents the path at no architectural cost.
- R1 turns `mesh-router-auth` into a standalone, generic **AppShield registrar**: its own image and its
  own README, with the Dex backend as the default. Then "the user has Keycloak" becomes "run the
  registrar with `REGISTRAR_BACKEND=keycloak` and an admin credential". Maison only ever learns one
  variable, `OIDC_REGISTRAR_URL`, which is the contract store apps already use.
- R2 is the clean end state. It's worth doing when the dash/dot work (#971) next touches the registrar's
  suffix logic.

Option C from section 2 (SSO as a store app) is then **R1 with the `dex` backend, shipped as an app**.
Bare Maison, Maison with local Dex, Maison with Keycloak and an NSL.SH box all use the same gate config
and the same store listing. Only what sits behind `OIDC_REGISTRAR_URL` changes.

### Where the user configures it

- **Bare Maison:** document the `.env.app` keys in `maison/docs/app-env.md` (M5): `OIDC_REGISTRAR_URL`,
  *or* `OIDC_ISSUER_URL` + client. Later, a Maison settings panel ("Single sign-on: none / registrar URL /
  issuer + client") that writes `.env.app` and offers to restart the gated apps.
- **Mesh template:** keep `ensure-maison-stack.sh` as it is. It already prefers a BYO issuer over the
  local registrar.
- **Precedence** (already in the script, should be stated in Maison's docs): issuer over registrar over
  password.

## 4. Case 1: AppShield alone, the docs and small features

Docs (no behaviour change). The first three were **done 2026-11-20**; the fourth was not:

- Lead the README with the two standalone quick starts, using the right image (`ghcr.io/nsl-sh/appshield`,
  current tag). Move "Running inside a Yundera mesh" to "Platform integration (registrar)" and describe
  the registrar as a protocol any platform can implement, with mesh-router-auth as the reference.
- Add a "Recipes" page: Caddy, Traefik and nginx in front; Keycloak, Authentik and Authelia client
  screenshots or field lists; "protect a LAN service with a password in 5 lines".
- In `registrar.md`, separate the protocol from the reference deployment (PTR attestation, container
  name equals subdomain, dash suffixes).
- Move the `/nhl-auth` and removed-settings history fully into `upgrading.md`. Plan to drop the aliases
  in a 5.0.

Features worth weighing (none needed for Yundera):

| Feature | Why | Size |
|---|---|---|
| `SESSION_COOKIE_NAME`, or a name derived per gate (M1) | Several gates on one host. Needed by Maison ports mode anyway. | Small |
| `USERS_FILE` (htpasswd bcrypt lines) | "A login for my household or team" without an IdP. Each user gets their own `Remote-User`. | Small to medium |
| Login throttling per IP/user | Today the only throttle is a constant 2 s per failure. Exposed standalone gates need more. | Small |
| `forward_auth` endpoint (`/AppShield/verify`, plus the login pages) | Lets Traefik, Caddy and nginx `auth_request` users adopt it without an extra hop (C8) | Medium: cookie domain and redirect handling differ from proxy mode |
| TOTP for password mode | Tempting, but it's where "small gate" turns into "IdP". Better to point to Authelia or Keycloak. | Not recommended |

## 5. Open questions

1. Do we want a separate, generic registrar repo or image (R1), or does it stay `mesh-router-auth`
   with more backends?
2. B4: is per-app client isolation a requirement for BYO IdPs, or is the shared client (R0) acceptable
   long term for home users?
3. Should Maison own an app's hosts towards the registrar (R2)? That adds an internal Maison API, which
   currently has no auth boundary of its own on a bare install.
4. M3: option A (per-app passwords), B (box-wide password) or C (SSO as a store app) as the bare-Maison
   default?
5. Go module and repo rename to `nsl-sh` (C2): do it at the next major, or leave it?
6. Which IdPs to support first in R1? Keycloak and Authentik are the common self-hosted pair. Authelia
   needs a restart per new client, so it's a poor fit for dynamic registration.

## 6. Still to verify

- ~~M1 cookie collision~~: reproduced (T1).
- ~~`PUBLIC_URL` together with registrar mode~~: compatible (T4).
- ~~Keycloak DCR~~: checked (T5). **Authentik and Zitadel DCR** are still unchecked, and Authelia has
  none. Check their current docs before choosing R1 backends.
- M1 in a real browser on a real ports-mode Maison (T1 used curl, whose cookie jar follows the same
  RFC 6265 host-only rule).
- The AppStoreLab and Worph stores haven't had the 4.1 gate sweep, so they still differ from
  YunderaAppStore.

## 7. Checks run on 2026-11-20

Everything ran on throwaway containers, removed afterwards: on holyhorse (a test PCS, apps untouched)
and on a local Keycloak 26.4.0. All of it used `ghcr.io/nsl-sh/appshield:4.1.0`.

| # | Check | Result |
|---|---|---|
| T1 | **M1.** Two password gates on `127.0.0.1:18081` and `:18082` with one curl cookie jar: log in to A (200), log in to B (200), then open A again | A answers **302 to its login**. The jar holds one `appshield_session` for host `127.0.0.1`: B's overwrote A's. |
| T2 | holyhorse registrar for `actualbudget` | `registered client_id=actualbudget redirects=4`: 3 dash names plus the dot name, from the registrar's own `REDIRECT_DOT_SUFFIXES`. Correct today, but a second copy of what Maison already knows (`APP_URLS` lists the same 4). |
| T3 | **B1.** A static gate (shared Keycloak client) configured like a store gate (`APP_NAME=actualbudget`, `REDIRECT_HOST_SUFFIXES=$APP_HOST_SUFFIXES` from holyhorse), hit on the dot host `actualbudget.holyhorse.nsl.sh` | `redirect_uri=https://actualbudget-holyhorse.nsl.sh/…`: the user is sent through the **dash** host. With `PUBLIC_URL=$APP_URLS` instead, the redirect URI stays on the dot host. |
| T3b | A full code flow on that `PUBLIC_URL` gate against Keycloak | Dash host (registered on the client): `login ok` in the gate log. Dot host (not registered): Keycloak refuses with `Invalid parameter: redirect_uri`. This is B2 in practice: every host of every app has to be registered by hand. |
| T4 | Registrar mode plus `PUBLIC_URL` | It boots (`mode oidc_only`), with no conflict. In the code (`oidcrp.adoptRedirectURIs`), the registrar's list replaces the configured origins. |
| T5 | Keycloak DCR (`/realms/<r>/clients-registrations/openid-connect`, advertised in discovery) | Anonymous registration: **403**, rejected by the default "Trusted Hosts" policy. With an admin-issued initial access token: **201** for `redirect_uris: ["https://someone-else.example/…"]`, so there is no host constraint. The `client_id` is a server-assigned UUID, so a registrar backend has to map app name to UUID (or create clients through the admin API with a chosen `clientId`). |

Docs changed the same day (unstaged):

- AppShield `README.md`:
  - standalone-first positioning;
  - image `ghcr.io/nsl-sh/appshield:4.1.0`;
  - "Running inside a Yundera mesh" replaced by "Platform integration: the registrar", with the
    reference deployment's conventions marked as such;
  - the M1 limit added under "Limits".
- AppShield `docs/registrar.md`: separates the protocol from the reference implementation's trust model.
- Maison `docs/app-env.md`: the new section "Single sign-on for gated apps" (M5), with the M1 and B1
  limits.

## References

- `README.md`, `docs/configuration.md`, `docs/registrar.md`, `docs/architecture.md`
- `internal/config/config.go` (mode derivation, `validateStatic`, host derivation),
  `internal/session/session.go` (`CookieName`)
- `mesh-router-root/mesh-router-auth/README.md` (registrar backends, PTR attestation, root app)
- `mesh-router-root/mesh-router-template-root/scripts/self-check/ensure-maison-stack.sh` (how `OIDC_*`
  reaches `.env.app`)
- `mesh-router-root/maison/docs/routing.md` (§ "The app's own address": `APP_URLS`,
  `APP_HOST_SUFFIXES`), `maison/docs/app-env.md`
- `YunderaAppStore/Apps/ActualBudget/docker-compose.yml` (the reference store gate)
