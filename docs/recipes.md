# Recipes

Copy-paste setups for the common cases. Every one has the same shape: **your TLS proxy → the gate
→ your app**, where the app is reachable only by the gate. Pin the image tag you actually run.

- [Protect a LAN service with a password](#protect-a-lan-service-with-a-password)
- [Caddy in front](#caddy-in-front)
- [Traefik in front](#traefik-in-front)
- [nginx in front](#nginx-in-front)
- [Identity providers](#identity-providers): Keycloak, Authentik, Authelia, Dex, Google
- [Checking a setup](#checking-a-setup)

## Protect a LAN service with a password

The smallest useful gate. There's no TLS, so keep it on a network you trust.

```yaml
services:
  gate:
    image: ghcr.io/nsl-sh/appshield:5.1.1
    ports: ["8080:80"]                 # the only published port
    environment:
      BACKEND_HOST: app
      BACKEND_PORT: "80"
      LISTEN_PORT: "80"
      PASSWORD: change-me              # user "admin"; or USERS_FILE for several people
    volumes: ["./appshield:/data"]
  app:
    image: your/app:1.2.3              # no `ports:`: only the gate reaches it
```

Leave `PASSWORD` out and the gate generates one, prints it in `docker logs gate`, and keeps it
in `./appshield/password`.

## Caddy in front

Caddy sends `X-Forwarded-Proto` and `X-Forwarded-Host` by default, and the default
`TRUSTED_PROXIES=private` believes them from a container on the same network.

```caddyfile
app.example.com {
	reverse_proxy gate:80
}
```

```yaml
services:
  caddy:
    image: caddy:2.10
    ports: ["80:80", "443:443"]
    volumes: ["./Caddyfile:/etc/caddy/Caddyfile:ro", "caddy-data:/data"]
  gate:
    image: ghcr.io/nsl-sh/appshield:5.1.1
    environment:
      BACKEND_HOST: app
      BACKEND_PORT: "80"
      LISTEN_PORT: "80"
      USERS_FILE: /run/secrets/users
    volumes: ["./users:/run/secrets/users:ro", "./appshield:/data"]
  app:
    image: your/app:1.2.3
volumes:
  caddy-data:
```

## Traefik in front

```yaml
services:
  gate:
    image: ghcr.io/nsl-sh/appshield:5.1.1
    environment:
      BACKEND_HOST: app
      BACKEND_PORT: "80"
      LISTEN_PORT: "80"
      PASSWORD_FILE: /run/secrets/app-password
    labels:
      traefik.enable: "true"
      traefik.http.routers.app.rule: Host(`app.example.com`)
      traefik.http.routers.app.entrypoints: websecure
      traefik.http.routers.app.tls.certresolver: le
      traefik.http.services.app.loadbalancer.server.port: "80"
```

Traefik sets `X-Forwarded-Proto` and `X-Forwarded-Host` itself. Label the gate, not the app,
and leave the app without Traefik labels.

## nginx in front

nginx forwards none of the headers the gate needs unless told to:

```nginx
server {
    listen 443 ssl;
    server_name app.example.com;
    # ssl_certificate …

    client_max_body_size 0;             # the gate enforces CLIENT_MAX_BODY_SIZE itself
    proxy_buffering off;                # SSE and streaming
    proxy_request_buffering off;
    proxy_read_timeout 1h;

    location / {
        proxy_pass http://gate:80;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header Upgrade $http_upgrade;       # websockets
        proxy_set_header Connection $connection_upgrade;
    }
}
# in the http block:
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
```

Without `X-Forwarded-Proto: https`, the gate builds `http://` redirect URIs and the provider
rejects them, and it leaves `Secure` off the cookie.

## Identity providers

The gate is a **confidential client using the authorization code flow** (PKCE is always on).
Whatever the provider, register these three addresses. `https://app.example.com` is the first
`PUBLIC_URL`; register every origin you list there.

| Setting | Value |
|---|---|
| Redirect URI | `https://app.example.com/AppShield/sso/callback` |
| Post-logout redirect URI | `https://app.example.com/AppShield/logged-out` |
| Back-channel logout URI (optional) | `https://app.example.com/AppShield/sso/backchannel-logout`. The provider must reach it server-to-server. |

The gate side is always the same:

```yaml
      PUBLIC_URL: https://app.example.com
      OIDC_ISSUER_URL: <issuer, below>
      OIDC_CLIENT_ID: <client id>
      OIDC_CLIENT_SECRET_FILE: /run/secrets/oidc
      # OIDC_INTERNAL_ISSUER_URL: http://keycloak:8080/realms/main   # provider on the same Docker network
      # OIDC_REQUIRED_GROUPS: admins
      # PASSWORD: …   # optional break-glass key, accepted only while the provider is down
```

Only the **ID token** is read, so groups must be in it.

### Keycloak

Tested with Keycloak 26.4.

1. **Clients › Create client:** OpenID Connect, a client ID such as `myapp`.
2. **Capability config:** turn *Client authentication* on, and keep only *Standard flow*.
3. **Login settings:** set *Valid redirect URIs* and *Valid post logout redirect URIs* to the
   values above. Wildcards are only allowed at the end of a path, so list each host.
4. **Credentials:** copy the client secret.
5. **Advanced › Backchannel logout URL** (optional): the back-channel URI above.

| Gate setting | Value |
|---|---|
| `OIDC_ISSUER_URL` | `https://<host>/realms/<realm>` |
| `OIDC_GROUPS_CLAIM` | `realm_access.roles` for realm roles. For groups, add a *Group Membership* mapper named `groups`, with *Add to ID token* on. |

### Authentik

1. **Applications › Providers › Create › OAuth2/OpenID Provider**, with client type
   *Confidential*.
2. Add the redirect URI (*strict* matching). Choose a **signing key**, because the gate verifies
   RS256/ES256 signatures and can't use a provider-wide HS256 secret.
3. Create an **Application** that uses the provider. Its slug is part of the issuer.

| Gate setting | Value |
|---|---|
| `OIDC_ISSUER_URL` | `https://<host>/application/o/<slug>` (the trailing `/` is trimmed) |
| Groups | Sent in `groups` by the default scope mapping |

### Authelia

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: myapp
        client_secret: '$pbkdf2-sha512$…'      # authelia crypto hash generate
        authorization_policy: two_factor
        redirect_uris:
          - https://app.example.com/AppShield/sso/callback
        scopes: [openid, profile, email, groups]
        response_types: [code]
        grant_types: [authorization_code]
        token_endpoint_auth_method: client_secret_basic
```

| Gate setting | Value |
|---|---|
| `OIDC_ISSUER_URL` | The Authelia URL |
| `OIDC_SCOPES` | `openid profile email groups` |

### Dex

```yaml
staticClients:
  - id: myapp
    secret: <secret>
    name: My app
    redirectURIs:
      - https://app.example.com/AppShield/sso/callback
```

`OIDC_ISSUER_URL` is Dex's `issuer`. Set `OIDC_SCOPES="openid profile email groups"` for groups.
RP-initiated and back-channel logout need a Dex build that has them.

### Google

Use **APIs & Services › Credentials › OAuth client ID › Web application**, with the redirect URI
above. `OIDC_ISSUER_URL=https://accounts.google.com`. Google has no groups, so restrict access
with your OAuth consent screen's user type, not with `OIDC_REQUIRED_GROUPS`.

## Checking a setup

```bash
docker logs gate | head -25        # the banner: mode, origins, issuer, cookie, warnings
curl -sI https://app.example.com/ | grep -i location
#   password: /AppShield/login?redirect=%2F     OIDC: /AppShield/sso/login?redirect=%2F
curl -s https://app.example.com/health        # 200, unauthenticated
```

- **The provider says the redirect URI is invalid.** Compare `redirect_uri=` in the provider's
  URL with what you registered. An `http://` there means the proxy isn't sending
  `X-Forwarded-Proto: https`, or isn't in `TRUSTED_PROXIES`.
- **Logged in, then asked again.** The cookie is `Secure` and the browser reached the gate over
  plain HTTP, or two gates share a host *and* an `APP_NAME`.
- **403 after login.** `OIDC_REQUIRED_GROUPS` is set and the ID token carries no matching group.
  The banner warns when `OIDC_SCOPES` doesn't ask for `groups`.
