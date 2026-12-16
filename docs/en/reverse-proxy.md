# Reverse proxies and the application outpost

NativeSSO can protect web applications that have **no sign-in of their own**: it decides who may reach
them, and passes the verified identity to them in HTTP headers. This works with any reverse proxy. This
guide has tested configurations for **nginx, Traefik, Caddy, Apache httpd and Envoy**, and notes for
Kubernetes ingress-nginx and HAProxy.

> Everything marked **verified** below was run against the real product (versions in the table in
> section 9) on 2026-12-14. Everything marked **not run** was written from the product's documentation
> and should be tested in your environment first. The checklist in
> [REVIEW-CHECKLIST.md](REVIEW-CHECKLIST.md) (section G) tells you how.

---

## 1. Concepts

### Two modes

| | **Forward auth** | **Proxy mode** |
| --- | --- | --- |
| Who forwards to your app? | Your reverse proxy | NativeSSO |
| What does the proxy ask NativeSSO? | "May this request pass?" before each request | Nothing: it simply routes the whole host to NativeSSO |
| Proxy features needed | An auth-subrequest feature (nginx `auth_request`, Traefik `forwardAuth`, Caddy `forward_auth`, Envoy `ext_authz`) | Only host-based routing — **works with every proxy** |
| Extra hop for application traffic | No | Yes (through NativeSSO) |
| WebSockets | Handled by your proxy | Supported (verified through nginx and Apache) |
| Choose it when | Your proxy has the feature and you want it to keep carrying the traffic | Your proxy has no auth feature (Apache, HAProxy, …) or you want the simplest setup |

### The sign-in handshake (both modes)

```
 Browser            Your reverse proxy              NativeSSO                   Application
    | GET /page            |                            |                            |
    |--------------------->|  "may it pass?" (no cookie)|                            |
    |                      |--------------------------->|                            |
    |   302 /outpost.nativesso/start?rd=/page   <-------|                            |
    |<---------------------|                            |                            |
    | GET /outpost.nativesso/start  (routed to NativeSSO)                            |
    |------------------------------------------------->|  303 to NativeSSO sign-in   |
    |<-------------------------------------------------| (you sign in as usual,      |
    |   ... returns to app host:                        |  group access is checked)   |
    | GET /outpost.nativesso/callback?code=..&state=..  |                            |
    |------------------------------------------------->| sets cookie nativesso_outpost
    |<-------------------------------------------------| 303 /page                   |
    | GET /page  (cookie)  |  "may it pass?" (cookie)   |                            |
    |--------------------->|--------------------------->| 200 + identity headers      |
    |                      |-------- request + X-NativeSSO-User ... ---------------->|
```

The session cookie `nativesso_outpost` belongs to the **application's host** (it is not NativeSSO's own
cookie), which is why the application host must route `/outpost.nativesso/` to NativeSSO.

### Three rules that apply to every proxy

1. **Route `/outpost.nativesso/` on the application's host to NativeSSO**, keeping the original `Host`
   header, and without any authentication on that route.
2. **Do not let the proxy rewrite NativeSSO's redirects.** NativeSSO sends absolute URLs; rewriting them
   (nginx `proxy_redirect` default, Apache `ProxyPassReverse`) breaks sign-in. *(Found while verifying.)*
3. **Never trust identity headers from the client.** Overwrite or strip every `X-NativeSSO-*` and
   `Remote-*` header on the way to the application (the examples do).

---

## 2. Register the application

In NativeSSO open **Proxy applications** (`/admin/proxy`, permission `proxy.manage`) and add:

| Field | Meaning |
| --- | --- |
| **External URL** | Exactly what users type: `https://app.example.com` (no path). Include the port only if it is not the default (`https://app.example.com:8443`). Plain `http` is accepted for `localhost`/`127.0.0.1` only. This host must **not** be NativeSSO's own host |
| **Mode** | *Forward* or *Proxy* |
| **Upstream URL** | Proxy mode only: where NativeSSO forwards, e.g. `http://10.0.0.5:3000` |
| **Required group** | Optional. Only members (nesting counts) may use the application. **Checked on every request**: removing someone from the group cuts access on their next request |
| **Session hours** | How long the application session lasts (default 8) |

Pausing an application ends its sessions at once; other NativeSSO processes pick up changes within about
five seconds.

---

## 3. What NativeSSO answers

### Check endpoints (forward auth)

| URL | Use with | Answers |
| --- | --- | --- |
| `/outpost.nativesso/auth` | Traefik, Caddy, ingress, any proxy that passes a 302 to the browser | **200** (+ identity headers) · **302** to sign-in for browsers (GET with `Accept: text/html`) · **401** for other clients · **403** if the user is not allowed or the host is unknown |
| `/outpost.nativesso/auth/nginx` | nginx `auth_request` (only understands 200/401/403) | 200 · 401 · 403, never a redirect |
| `/outpost.nativesso/auth/<original path>` | Envoy `ext_authz` (appends the original path, keeps method and Host) | same as `/auth` |

The proxy tells NativeSSO which application and page are meant with `X-Forwarded-Host` and
`X-Forwarded-Uri` (also understood: `X-Original-URL`, `X-Original-URI`, or the plain `Host` header). The
browser's `Cookie` header must be forwarded to the check.

### Identity headers (added on 200)

| Header | Content |
| --- | --- |
| `X-NativeSSO-User`, `Remote-User` | username |
| `X-NativeSSO-Email`, `Remote-Email` | email address |
| `X-NativeSSO-Name`, `Remote-Name` | display name |
| `X-NativeSSO-Uid` | stable user ID (use this, not the username, as a database key) |
| `X-NativeSSO-Groups`, `Remote-Groups` | comma-separated names of all groups, nesting included |

### Other URLs on the application host

| URL | Purpose |
| --- | --- |
| `/outpost.nativesso/start?rd=<url-encoded path>` | begin sign-in (`rd_raw=<path>` takes the rest of the query verbatim, for proxies that cannot URL-encode) |
| `/outpost.nativesso/callback` | completes sign-in and sets the cookie |
| `/outpost.nativesso/sign_out` | ends the application session (link to it from your application) |

---

## 4. Forward auth — configurations

Placeholders: `app.example.com` (your application), `127.0.0.1:8080` (NativeSSO), `127.0.0.1:3000` (the
application). Complete files are in [`deploy/proxy/`](../../deploy/proxy/).

### nginx — **verified** (nginx 1.30)

Needs `ngx_http_auth_request_module` (present in distribution packages). Because `auth_request` only
understands 200/401/403, unauthenticated requests are turned into a redirect with `error_page`.

```nginx
upstream nativesso { server 127.0.0.1:8080; }
upstream app       { server 127.0.0.1:3000; }

server {
    listen 443 ssl;
    server_name app.example.com;
    # ssl_certificate / ssl_certificate_key ...

    # 1. Handshake endpoints are served by NativeSSO.
    location /outpost.nativesso/ {
        proxy_pass http://nativesso;
        proxy_redirect off;                       # rule 2: never rewrite NativeSSO's redirects
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Host  $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # 2. Internal check.
    location = /_nativesso_auth {
        internal;
        proxy_pass http://nativesso/outpost.nativesso/auth/nginx;
        proxy_pass_request_body off;
        proxy_set_header Content-Length   "";
        proxy_set_header Host             $http_host;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_set_header X-Forwarded-Uri  $request_uri;
    }

    # 3. The protected application.
    location / {
        auth_request /_nativesso_auth;
        error_page 401 = @nativesso_signin;

        auth_request_set $nsso_user   $upstream_http_x_nativesso_user;
        auth_request_set $nsso_email  $upstream_http_x_nativesso_email;
        auth_request_set $nsso_name   $upstream_http_x_nativesso_name;
        auth_request_set $nsso_groups $upstream_http_x_nativesso_groups;

        proxy_set_header X-NativeSSO-User   $nsso_user;     # rule 3: overwrite what the client sent
        proxy_set_header X-NativeSSO-Email  $nsso_email;
        proxy_set_header X-NativeSSO-Name   $nsso_name;
        proxy_set_header X-NativeSSO-Groups $nsso_groups;
        proxy_set_header X-NativeSSO-Uid    "";
        proxy_set_header Remote-User        "";            # an empty value removes the header
        proxy_set_header Remote-Email       "";
        proxy_set_header Remote-Name        "";
        proxy_set_header Remote-Groups      "";

        proxy_set_header Host $http_host;
        proxy_pass http://app;
    }

    location @nativesso_signin {
        return 302 $scheme://$http_host/outpost.nativesso/start?rd_raw=$request_uri;
    }
}
```

Notes: with this pattern *every* unauthenticated request (including API calls) gets the 302. To answer
non-browser clients with 401, add a `map $http_accept $nsso_wants_html` and `if` in `@nativesso_signin`.
`rd_raw` is used because plain nginx cannot URL-encode `$request_uri`; page URLs with `&` survive.

### Traefik v3 — **verified** (Traefik 3.8)

Dynamic file configuration; the static configuration only needs an entry point and the file provider.

```yaml
http:
  middlewares:
    nativesso-auth:
      forwardAuth:
        address: "http://127.0.0.1:8080/outpost.nativesso/auth"
        trustForwardHeader: false      # Traefik writes X-Forwarded-Host/Uri itself
        maxResponseBodySize: 65536
        authResponseHeaders:
          - X-NativeSSO-User
          - X-NativeSSO-Email
          - X-NativeSSO-Name
          - X-NativeSSO-Uid
          - X-NativeSSO-Groups
          - Remote-User
          - Remote-Email
          - Remote-Name
          - Remote-Groups
  routers:
    app-outpost:                       # handshake endpoints: no middleware, higher priority
      rule: "Host(`app.example.com`) && PathPrefix(`/outpost.nativesso/`)"
      entryPoints: [websecure]
      priority: 100
      service: nativesso
      tls: {}
    app:
      rule: "Host(`app.example.com`)"
      entryPoints: [websecure]
      priority: 10
      middlewares: [nativesso-auth]
      service: app
      tls: {}
  services:
    nativesso: { loadBalancer: { servers: [ { url: "http://127.0.0.1:8080" } ] } }
    app:       { loadBalancer: { servers: [ { url: "http://127.0.0.1:3000" } ] } }
```

Traefik forwards the browser's cookies and `Accept` header to the check by default, and passes NativeSSO's
302 straight to the browser. Traefik also overwrites `authResponseHeaders` on the application request, so
client-supplied copies are replaced. **Docker labels** (not run, same keys) are in
`deploy/proxy/traefik-docker-labels.yml`. Traefik v2 uses the same keys except `maxResponseBodySize` (v3 only; omit it there).

### Caddy v2 — **verified** (Caddy 2.11)

```caddyfile
app.example.com {
	handle /outpost.nativesso/* {
		reverse_proxy 127.0.0.1:8080
	}
	handle {
		forward_auth 127.0.0.1:8080 {
			uri /outpost.nativesso/auth
			copy_headers X-NativeSSO-User X-NativeSSO-Email X-NativeSSO-Name X-NativeSSO-Uid X-NativeSSO-Groups Remote-User Remote-Email Remote-Name Remote-Groups
		}
		reverse_proxy 127.0.0.1:3000
	}
}
```

Caddy keeps the original `Host`, sends `X-Forwarded-Host`/`-Uri`, and copies a non-2xx answer (the sign-in
redirect) to the browser. `copy_headers` replaces client-supplied values. No extra header settings are needed
(Caddy even warns that `header_up X-Forwarded-Host` is unnecessary).

### Envoy — **verified** (Envoy 1.32)

HTTP `ext_authz` filter; Envoy appends the original path and keeps the method and `Host`, which NativeSSO
accepts at `/outpost.nativesso/auth/<path>`. Exempt the handshake route from the filter. Full file:
`deploy/proxy/envoy-ext-authz.yaml`.

```yaml
http_filters:
- name: envoy.filters.http.ext_authz
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    transport_api_version: V3
    allowed_headers: { patterns: [ { exact: cookie }, { exact: accept } ] }
    http_service:
      server_uri: { uri: "http://127.0.0.1:8080", cluster: nativesso, timeout: 2s }
      path_prefix: /outpost.nativesso/auth
      authorization_response:
        allowed_upstream_headers: { patterns: [ { prefix: x-nativesso- }, { prefix: remote- } ] }
        allowed_client_headers:   { patterns: [ { exact: location } ] }
# and on the /outpost.nativesso/ route:
#   typed_per_filter_config:
#     envoy.filters.http.ext_authz:
#       "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
#       disabled: true
```

### Kubernetes ingress-nginx — **not run**

Two Ingress objects (application with annotations; handshake path without). See
`deploy/proxy/ingress-nginx.yaml`. The key annotations:

```yaml
nginx.ingress.kubernetes.io/auth-url: "http://nativesso.<ns>.svc.cluster.local:8080/outpost.nativesso/auth/nginx"
nginx.ingress.kubernetes.io/auth-signin: "https://$host/outpost.nativesso/start?rd=$escaped_request_uri"
nginx.ingress.kubernetes.io/auth-response-headers: "X-NativeSSO-User, X-NativeSSO-Email, X-NativeSSO-Name, X-NativeSSO-Uid, X-NativeSSO-Groups"
```

ingress-nginx describes the original request in `X-Original-URL`, which NativeSSO reads when
`X-Forwarded-Host` is missing. If sign-in returns you to `/`, your version does not send it: add the
`X-Forwarded-Host`/`X-Forwarded-Uri` headers with an `auth-snippet` (if your cluster allows snippets).

### Apache httpd and HAProxy

Neither has a built-in authentication subrequest. **Use proxy mode (next section).** Community modules or
Lua scripts exist but are not covered or tested here.

---

## 5. Proxy mode — configurations

Set the application's mode to *Proxy* with its upstream URL. The proxy only routes the whole host to
NativeSSO, **keeping the original `Host` header**. NativeSSO authenticates, strips client-supplied identity
headers and the outpost cookie, adds the identity headers, and forwards (WebSockets included).

### nginx — **verified**
```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }

server {
    listen 443 ssl;
    server_name app.example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_redirect off;                       # required
        proxy_http_version 1.1;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade           $http_upgrade;     # WebSockets
        proxy_set_header Connection        $connection_upgrade;
        proxy_read_timeout 1h;
    }
}
```
**Pitfall verified:** with a literal `proxy_pass http://127.0.0.1:8080;` and the default `proxy_redirect`,
nginx rewrites NativeSSO's sign-in redirect to the application's own address and sign-in loops. Always set
`proxy_redirect off;`.

### Apache httpd 2.4 — **verified** (2.4.72)
Modules: `proxy`, `proxy_http`, `proxy_wstunnel`, `rewrite`, `headers`, `ssl`.
```apache
<VirtualHost *:443>
    ServerName app.example.com
    # SSLEngine on / certificates ...
    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "https"

    RewriteEngine On
    RewriteCond %{HTTP:Upgrade} =websocket [NC]
    RewriteRule ^/(.*)$ ws://127.0.0.1:8080/$1 [P,L]

    ProxyPass / http://127.0.0.1:8080/
    # NO "ProxyPassReverse": it rewrites NativeSSO's redirects and breaks sign-in.
</VirtualHost>
```

### Caddy — **not run as a whole** (same route as the verified handshake)
```caddyfile
app.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

### Traefik — **not run as a whole** (same router as the verified handshake)
Route `Host(`app.example.com`)` to the NativeSSO service, with no middleware.

### HAProxy — **not run**
```haproxy
frontend https_in
    bind :443 ssl crt /etc/haproxy/certs/app.example.com.pem
    http-request set-header X-Forwarded-Proto https
    use_backend nativesso if { hdr(host) -i app.example.com }
backend nativesso
    timeout tunnel 1h
    server nativesso 127.0.0.1:8080
```

---

## 6. The same reverse proxy in front of NativeSSO itself

Put TLS in front of the NativeSSO web interface the same way: route the NativeSSO host to
`127.0.0.1:8080`, keep `Host`, set `proxy_redirect off` (nginx), and do not add `ProxyPassReverse`
(Apache). Set `NATIVESSO_ISSUER` to the public HTTPS URL. NativeSSO uses the connection address for
login throttling and "new location" notices, so behind a proxy every user appears to come from the
proxy's address (see the operations guide).

---

## 7. Verify with `curl`

```bash
# 1. Unknown host -> 403 (deny by default)
curl -si -H 'X-Forwarded-Host: nope.example.com' http://127.0.0.1:8080/outpost.nativesso/auth | head -1
# 2. Known host, no session: browsers get a redirect, others 401
curl -si -H 'X-Forwarded-Host: app.example.com' -H 'Accept: text/html' http://127.0.0.1:8080/outpost.nativesso/auth | grep -i -E '^(HTTP|location)'
# 3. Through your proxy
curl -si -H 'Accept: text/html' https://app.example.com/ | grep -i -E '^(HTTP|location)'
# 4. The whole flow, headers included
deploy/proxy/smoke-test.sh https://app.example.com https://sso.example.com USER 'PASSWORD'
```
`smoke-test.sh` needs an upstream that echoes request headers as JSON.

---

## 8. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Endless redirects between the app and sign-in | `/outpost.nativesso/` is not routed to NativeSSO on the application host; or the cookie is dropped (the external URL's scheme/host differs from what the browser uses; `Secure` cookies need HTTPS) |
| Sign-in ends on the application's own address with a 404 for `/outpost.nativesso/authorize` | The proxy rewrote NativeSSO's redirect: set `proxy_redirect off` (nginx) / remove `ProxyPassReverse` (Apache) |
| 403 "no application is configured for this host" | The proxy did not send the application's host (`X-Forwarded-Host`/`Host`), or it differs from the registered external URL (check scheme and port) |
| 403 "you do not have access" | The user is not in the required group (nesting counts) or is disabled |
| Identity headers missing in the application | Forward auth: the header list (`authResponseHeaders`, `copy_headers`, `auth_request_set`, `allowed_upstream_headers`) does not include them. Names are case-insensitive |
| Sign-in returns to `/` instead of the page | The proxy did not pass `X-Forwarded-Uri`/the original path (see section 3) |
| Works for GET, fails for POST (Envoy) | Use the `/outpost.nativesso/auth` prefix form (any method is accepted there) |
| Session lost after a while | Session length (default 8 h), or the user lost group membership, or the application was paused |
| Everyone appears from one IP | Normal behind a proxy (see section 6) |

---

## 9. What was verified, and how

All checks used a real NativeSSO server, an echo application and the real proxy, with the sequence in
`deploy/proxy/smoke-test.sh`: anonymous browser → 302; anonymous API client → 401 (nginx: 302 by design);
full sign-in returning to the original page *including a query string with `&`*; identity headers present;
client-spoofed headers replaced; sign-out ends the session.

| Proxy | Version | Mode | Result |
| --- | --- | --- | --- |
| nginx | 1.30.8 | forward auth, proxy mode, WebSockets | passed |
| Traefik | 3.8.2 | forward auth | passed |
| Caddy | 2.11.9 | forward auth | passed |
| Apache httpd | 2.4.72 | proxy mode, WebSockets | passed |
| Envoy | 1.32 | forward auth (`ext_authz`) | passed |
| ingress-nginx, HAProxy, Traefik/Caddy proxy-mode files, Traefik Docker labels | — | — | **not run** |

TLS termination, HTTP/2 and production certificates were not part of the tests (they ran over plain HTTP on
loopback). Re-run `smoke-test.sh` against your real setup.

## 10. Limits

Per-path policies, several hostnames per application, injecting credentials for legacy applications, and
single logout from the application are not supported. In forward-auth mode the application can see the
`nativesso_outpost` cookie (it is only valid for that application); proxy mode removes it.
