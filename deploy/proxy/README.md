# Reverse-proxy examples for the NativeSSO outpost

Working configurations for protecting an application (`app.example.com`) with NativeSSO.
Replace `app.example.com`, `127.0.0.1:8080` (NativeSSO) and `127.0.0.1:3000` (your application).
Register the application first at `/admin/proxy` with the external URL exactly as users type it
(`https://app.example.com`). Full explanation: [docs/en/reverse-proxy.md](../../docs/en/reverse-proxy.md)
and [docs/he/reverse-proxy.md](../../docs/he/reverse-proxy.md).

| File | Mode | Verified against |
| --- | --- | --- |
| `nginx-forward-auth.conf` | forward auth | nginx 1.30 |
| `nginx-proxy-mode.conf` | proxy mode (incl. WebSockets) | nginx 1.30 |
| `traefik-forward-auth.yml` | forward auth | Traefik 3.8 |
| `traefik-docker-labels.yml` | forward auth (Docker labels) | not run (same keys as the file above) |
| `Caddyfile.forward-auth` | forward auth | Caddy 2.11 |
| `Caddyfile.proxy-mode` | proxy mode | not run (same route as the verified handshake) |
| `apache-proxy-mode.conf` | proxy mode (incl. WebSockets) | Apache httpd 2.4.72 |
| `envoy-ext-authz.yaml` | forward auth | Envoy 1.32 |
| `ingress-nginx.yaml` | forward auth on Kubernetes | not run |
| `haproxy-proxy-mode.cfg` | proxy mode | not run |

`smoke-test.sh` repeats the checks used for verification against a running setup.
