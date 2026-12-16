# Reverse proxy ו-outpost לאפליקציות

NativeSSO יכולה להגן על אפליקציות ווב **שאין להן התחברות משלהן**: היא מחליטה מי רשאי להגיע אליהן, ומעבירה להן את הזהות המאומתת בכותרות HTTP.
זה עובד עם כל reverse proxy. המדריך כולל הגדרות שנבדקו עבור **nginx, ‏Traefik, ‏Caddy, ‏Apache httpd ו-Envoy**, והערות עבור Kubernetes ingress-nginx ו-HAProxy.

> כל מה שמסומן **verified** הורץ מול המוצר האמיתי (גרסאות בטבלה שבסעיף 9) ב-14.12.2026. כל מה שמסומן **not run** נכתב לפי התיעוד של המוצר
> ויש לבדוק אותו בסביבה שלכם לפני שימוש. רשימת הבדיקה ב-[REVIEW-CHECKLIST.md](REVIEW-CHECKLIST.md) (סעיף ז) מסבירה איך.

---

## 1. מושגים

### שני מצבים

| | **Forward auth** | **Proxy mode** |
| --- | --- | --- |
| מי מעביר לאפליקציה? | ה-reverse proxy שלכם | NativeSSO |
| מה ה-proxy שואל את NativeSSO? | "האם הבקשה הזו רשאית לעבור?" לפני כל בקשה | כלום: הוא רק מנתב את כל המארח אל NativeSSO |
| יכולות נדרשות ב-proxy | יכולת של בקשת אימות משנית (nginx ‏`auth_request`, ‏Traefik ‏`forwardAuth`, ‏Caddy ‏`forward_auth`, ‏Envoy ‏`ext_authz`) | ניתוב לפי מארח בלבד — **עובד עם כל proxy** |
| קפיצה נוספת לתעבורת האפליקציה | לא | כן (דרך NativeSSO) |
| ‏WebSockets | מטופל על ידי ה-proxy שלכם | נתמך (נבדק דרך nginx ו-Apache) |
| מתי לבחור | ל-proxy יש את היכולת ואתם רוצים שימשיך לשאת את התעבורה | ל-proxy אין יכולת אימות (Apache, ‏HAProxy, …) או שרוצים את ההגדרה הפשוטה ביותר |

### לחיצת היד של ההתחברות (בשני המצבים)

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

עוגיית הסשן `nativesso_outpost` שייכת ל**מארח האפליקציה** (היא אינה העוגייה של NativeSSO עצמה), ולכן מארח האפליקציה חייב לנתב את `/outpost.nativesso/` אל NativeSSO.

### שלושה כללים שחלים על כל proxy

1. **לנתב את `/outpost.nativesso/` במארח האפליקציה אל NativeSSO**, תוך שמירה על כותרת `Host` המקורית, וללא כל אימות בנתיב הזה.
2. **לא לאפשר ל-proxy לשכתב את ההפניות של NativeSSO.** NativeSSO שולחת כתובות מוחלטות; שכתובן (ברירת המחדל של `proxy_redirect` ב-nginx, ‏`ProxyPassReverse` ב-Apache)
   שובר את ההתחברות. *(התגלה במהלך האימות.)*
3. **לעולם לא לסמוך על כותרות זהות מהלקוח.** יש לדרוס או להסיר כל כותרת `X-NativeSSO-*` ו-`Remote-*` בדרך לאפליקציה (הדוגמאות עושות זאת).

---

## 2. רישום האפליקציה

ב-NativeSSO פותחים **Proxy applications** (`/admin/proxy`, הרשאה `proxy.manage`) ומוסיפים:

| שדה | משמעות |
| --- | --- |
| **External URL** | בדיוק מה שהמשתמשים מקלידים: `https://app.example.com` (ללא נתיב). לכלול פורט רק אם אינו ברירת המחדל (`https://app.example.com:8443`). ‏`http` רגיל מתקבל רק עבור `localhost`/`127.0.0.1`. המארח הזה **אסור** שיהיה המארח של NativeSSO עצמה |
| **Mode** | *Forward* או *Proxy* |
| **Upstream URL** | רק ב-proxy mode: לאן NativeSSO מעבירה, למשל `http://10.0.0.5:3000` |
| **Required group** | אופציונלי. רק חברים (קינון נחשב) יכולים להשתמש באפליקציה. **נבדק בכל בקשה**: הסרת מישהו מהקבוצה חותכת את הגישה בבקשה הבאה שלו |
| **Session hours** | משך הסשן של האפליקציה (ברירת מחדל 8) |

השהיית אפליקציה מסיימת את הסשנים שלה מיד; תהליכי NativeSSO אחרים קולטים שינויים תוך כחמש שניות.

---

## 3. מה NativeSSO עונה

### נקודות בדיקה (forward auth)

| כתובת | לשימוש עם | תשובות |
| --- | --- | --- |
| `/outpost.nativesso/auth` | ‏Traefik, ‏Caddy, ‏ingress, כל proxy שמעביר 302 לדפדפן | **200** (+ כותרות זהות) · **302** להתחברות לדפדפנים (GET עם `Accept: text/html`) · **401** ללקוחות אחרים · **403** אם המשתמש אינו מורשה או המארח לא מוכר |
| `/outpost.nativesso/auth/nginx` | ‏nginx ‏`auth_request` (מבין רק 200/401/403) | ‏200 · 401 · 403, לעולם לא הפניה |
| `/outpost.nativesso/auth/<original path>` | ‏Envoy ‏`ext_authz` (מוסיף את הנתיב המקורי, שומר שיטה ו-Host) | כמו `/auth` |

ה-proxy מודיע ל-NativeSSO לאיזו אפליקציה ואיזה דף הכוונה באמצעות `X-Forwarded-Host` ו-`X-Forwarded-Uri` (מובנים גם: `X-Original-URL`,‏ `X-Original-URI`, או כותרת `Host` רגילה).
כותרת ה-`Cookie` של הדפדפן חייבת להיות מועברת לבדיקה.

### כותרות זהות (נוספות ב-200)

| כותרת | תוכן |
| --- | --- |
| `X-NativeSSO-User`, ‏`Remote-User` | שם משתמש |
| `X-NativeSSO-Email`, ‏`Remote-Email` | כתובת מייל |
| `X-NativeSSO-Name`, ‏`Remote-Name` | שם תצוגה |
| `X-NativeSSO-Uid` | מזהה משתמש יציב (להשתמש בו, ולא בשם המשתמש, כמפתח במסד נתונים) |
| `X-NativeSSO-Groups`, ‏`Remote-Groups` | שמות כל הקבוצות מופרדים בפסיקים, כולל קינון |

### כתובות נוספות במארח האפליקציה

| כתובת | מטרה |
| --- | --- |
| `/outpost.nativesso/start?rd=<url-encoded path>` | פתיחת התחברות (`rd_raw=<path>` לוקח את שארית ה-query כמות שהיא, ל-proxies שאינם יכולים לקדד URL) |
| `/outpost.nativesso/callback` | משלים את ההתחברות ומציב את העוגייה |
| `/outpost.nativesso/sign_out` | מסיים את סשן האפליקציה (קשרו אליו מהאפליקציה שלכם) |

---

## 4. Forward auth — הגדרות

שמות לדוגמה: ‏`app.example.com` (האפליקציה שלכם), ‏`127.0.0.1:8080` (NativeSSO), ‏`127.0.0.1:3000` (האפליקציה). קבצים מלאים נמצאים ב-[`deploy/proxy/`](../../deploy/proxy/).

### nginx — **verified** ‏(nginx 1.30)

דורש `ngx_http_auth_request_module` (קיים בחבילות ההפצה). מכיוון ש-`auth_request` מבין רק 200/401/403, בקשות לא מאומתות הופכות להפניה באמצעות `error_page`.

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

הערות: בדפוס הזה *כל* בקשה לא מאומתת (כולל קריאות API) מקבלת 302. כדי לענות ב-401 ללקוחות שאינם דפדפן, הוסיפו `map $http_accept $nsso_wants_html` ו-`if` ב-`@nativesso_signin`.
משתמשים ב-`rd_raw` כי nginx רגיל אינו יכול לקדד `$request_uri`; כתובות דפים עם `&` נשמרות.

### Traefik v3 — **verified** ‏(Traefik 3.8)

תצורה דינמית בקובץ; התצורה הסטטית צריכה רק entry point וספק קבצים.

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

כברירת מחדל Traefik מעביר לבדיקה את העוגיות ואת כותרת `Accept` של הדפדפן, ומעביר את ה-302 של NativeSSO ישירות לדפדפן. Traefik גם דורס את `authResponseHeaders` בבקשה לאפליקציה,
כך שעותקים שסופקו על ידי הלקוח מוחלפים. **תוויות Docker** (not run, אותם מפתחות) נמצאות ב-`deploy/proxy/traefik-docker-labels.yml`.
‏Traefik v2 משתמש באותם מפתחות פרט ל-`maxResponseBodySize` (v3 בלבד; יש להשמיט אותו שם).

### Caddy v2 — **verified** ‏(Caddy 2.11)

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

‏Caddy שומר את ה-`Host` המקורי, שולח `X-Forwarded-Host`/`-Uri`, ומעתיק תשובה שאינה 2xx (ההפניה להתחברות) אל הדפדפן. ‏`copy_headers` מחליף ערכים שסופקו על ידי הלקוח.
אין צורך בהגדרות כותרות נוספות (Caddy אפילו מזהיר ש-`header_up X-Forwarded-Host` מיותר).

### Envoy — **verified** ‏(Envoy 1.32)

מסנן HTTP‏ `ext_authz`; ‏Envoy מוסיף את הנתיב המקורי ושומר את השיטה ואת `Host`, ו-NativeSSO מקבלת זאת ב-`/outpost.nativesso/auth/<path>`. יש לפטור את נתיב לחיצת היד מהמסנן.
קובץ מלא: `deploy/proxy/envoy-ext-authz.yaml`.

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

שני אובייקטי Ingress (האפליקציה עם annotations; נתיב לחיצת היד בלעדיהם). ראו `deploy/proxy/ingress-nginx.yaml`. ה-annotations העיקריים:

```yaml
nginx.ingress.kubernetes.io/auth-url: "http://nativesso.<ns>.svc.cluster.local:8080/outpost.nativesso/auth/nginx"
nginx.ingress.kubernetes.io/auth-signin: "https://$host/outpost.nativesso/start?rd=$escaped_request_uri"
nginx.ingress.kubernetes.io/auth-response-headers: "X-NativeSSO-User, X-NativeSSO-Email, X-NativeSSO-Name, X-NativeSSO-Uid, X-NativeSSO-Groups"
```

‏ingress-nginx מתאר את הבקשה המקורית ב-`X-Original-URL`, ש-NativeSSO קוראת כש-`X-Forwarded-Host` חסר. אם ההתחברות מחזירה ל-`/` במקום לדף שביקשתם, הגרסה שלכם אינה שולחת אותה:
הוסיפו את הכותרות `X-Forwarded-Host`/`X-Forwarded-Uri` עם `auth-snippet` (אם האשכול מתיר snippets).

### Apache httpd ו-HAProxy

לאף אחד מהם אין בקשת אימות משנית מובנית. **השתמשו ב-proxy mode (הסעיף הבא).** קיימים מודולים קהילתיים או סקריפטי Lua אך הם אינם מכוסים או נבדקים כאן.

---

## 5. Proxy mode — הגדרות

מגדירים את מצב האפליקציה ל-*Proxy* עם כתובת ה-upstream שלה. ה-proxy רק מנתב את כל המארח אל NativeSSO, **תוך שמירה על כותרת `Host` המקורית**.
‏NativeSSO מאמתת, מסירה כותרות זהות שסופקו על ידי הלקוח ואת עוגיית ה-outpost, מוסיפה את כותרות הזהות ומעבירה (כולל WebSockets).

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
**מלכודת שאומתה:** עם `proxy_pass http://127.0.0.1:8080;` מילולי ו-`proxy_redirect` ברירת מחדל, ‏nginx משכתב את הפניית ההתחברות של NativeSSO לכתובת של האפליקציה עצמה וההתחברות נכנסת ללולאה.
יש תמיד להגדיר `proxy_redirect off;`.

### Apache httpd 2.4 — **verified** ‏(2.4.72)
מודולים: ‏`proxy`, ‏`proxy_http`, ‏`proxy_wstunnel`, ‏`rewrite`, ‏`headers`, ‏`ssl`.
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

### Caddy — **not run כמכלול** (אותו נתיב שאומת עבור לחיצת היד)
```caddyfile
app.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

### Traefik — **not run כמכלול** (אותו router שאומת עבור לחיצת היד)
מנתבים את `Host(`app.example.com`)` לשירות NativeSSO, ללא middleware.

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

## 6. אותו reverse proxy לפני NativeSSO עצמה

מציבים TLS לפני ממשק הווב של NativeSSO באותו אופן: מנתבים את המארח של NativeSSO אל `127.0.0.1:8080`, שומרים על `Host`, מגדירים `proxy_redirect off` (nginx), ולא מוסיפים `ProxyPassReverse` (Apache).
מגדירים את `NATIVESSO_ISSUER` לכתובת ה-HTTPS הציבורית. ‏NativeSSO משתמשת בכתובת החיבור להאטת התחברות ולהתראות "מיקום חדש", ולכן מאחורי proxy כל משתמש נראה כמגיע מכתובת ה-proxy (ראו מדריך התפעול).

---

## 7. בדיקה עם `curl`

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
‏`smoke-test.sh` דורש upstream שמחזיר את כותרות הבקשה כ-JSON.

---

## 8. פתרון תקלות

| סימפטום | סיבה ופתרון |
| --- | --- |
| הפניות אינסופיות בין האפליקציה להתחברות | הנתיב `/outpost.nativesso/` אינו מנותב אל NativeSSO במארח האפליקציה; או שהעוגייה נשמטת (הסכמה/מארח של ה-External URL שונים ממה שהדפדפן משתמש; עוגיות `Secure` דורשות HTTPS) |
| ההתחברות מסתיימת בכתובת של האפליקציה עצמה עם 404 עבור `/outpost.nativesso/authorize` | ה-proxy שכתב את ההפניה של NativeSSO: להגדיר `proxy_redirect off` (nginx) / להסיר `ProxyPassReverse` (Apache) |
| ‏403 "no application is configured for this host" | ה-proxy לא שלח את מארח האפליקציה (`X-Forwarded-Host`/`Host`), או שהוא שונה מה-External URL הרשום (בדקו סכמה ופורט) |
| ‏403 "you do not have access" | המשתמש אינו בקבוצה הנדרשת (קינון נחשב) או מושבת |
| כותרות זהות חסרות באפליקציה | ב-forward auth: רשימת הכותרות (`authResponseHeaders`, ‏`copy_headers`, ‏`auth_request_set`, ‏`allowed_upstream_headers`) אינה כוללת אותן. השמות אינם תלויי רישיות |
| ההתחברות מחזירה ל-`/` במקום לדף | ה-proxy לא העביר `X-Forwarded-Uri`/את הנתיב המקורי (ראו סעיף 3) |
| עובד ב-GET, נכשל ב-POST (Envoy) | להשתמש בצורת הקידומת `/outpost.nativesso/auth` (מקבלת כל שיטה) |
| הסשן אובד אחרי זמן מה | אורך הסשן (ברירת מחדל 8 שעות), או שהמשתמש איבד חברות בקבוצה, או שהאפליקציה הושהתה |
| כולם נראים מכתובת IP אחת | נורמלי מאחורי proxy (ראו סעיף 6) |

---

## 9. מה אומת ואיך

כל הבדיקות השתמשו בשרת NativeSSO אמיתי, באפליקציית echo וב-proxy האמיתי, עם הרצף שב-`deploy/proxy/smoke-test.sh`: דפדפן אנונימי ← 302; לקוח API אנונימי ← 401 (ב-nginx: 302 בתכנון);
התחברות מלאה עם חזרה לדף המקורי *כולל query string עם `&`*; כותרות זהות קיימות; כותרות שזויפו על ידי הלקוח הוחלפו; יציאה מסיימת את הסשן.

| Proxy | גרסה | מצב | תוצאה |
| --- | --- | --- | --- |
| nginx | 1.30.8 | ‏forward auth, ‏proxy mode, ‏WebSockets | עבר |
| Traefik | 3.8.2 | ‏forward auth | עבר |
| Caddy | 2.11.9 | ‏forward auth | עבר |
| Apache httpd | 2.4.72 | ‏proxy mode, ‏WebSockets | עבר |
| Envoy | 1.32 | ‏forward auth ‏(`ext_authz`) | עבר |
| ingress-nginx, ‏HAProxy, קבצי proxy-mode של Traefik/Caddy, תוויות Docker של Traefik | — | — | **not run** |

סיום TLS, ‏HTTP/2 ותעודות פרודקשן לא היו חלק מהבדיקות (הן רצו ב-HTTP רגיל על loopback). הריצו שוב את `smoke-test.sh` מול ההתקנה האמיתית שלכם.

## 10. מגבלות

מדיניות לפי נתיב, כמה hostnames לאפליקציה, הזרקת פרטי גישה לאפליקציות ישנות והתנתקות יחידה מהאפליקציה אינם נתמכים. ב-forward auth האפליקציה יכולה לראות את העוגייה `nativesso_outpost`
(היא תקפה רק לאפליקציה הזו); ‏proxy mode מסיר אותה.
