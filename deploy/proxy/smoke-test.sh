#!/bin/bash
# Smoke test for a proxy in front of an application protected by the NativeSSO outpost.
#
#   smoke-test.sh APP_URL NATIVESSO_URL USER 'PASSWORD'
#   smoke-test.sh http://localhost:18081 http://127.0.0.1:18080 admin 'a long enough password'
#
# APP_URL is the external URL registered at /admin/proxy; the user must be allowed to use the application.
# The upstream must answer with JSON {"path":..., "headers":{...}} (any echo service does) so the
# identity headers can be checked. Needs curl and python3.
APP=${1:?APP_URL}; NSSO=${2:?NATIVESSO_URL}; USERNAME=${3:?USER}; PASSWORD=${4:?PASSWORD}
J=$(mktemp); trap 'rm -f $J' EXIT
P=$APP
echo "== anonymous browser (expect 302 to start)"
curl -s -o /dev/null -w "%{http_code} %{redirect_url}\n" -H 'Accept: text/html' "$P/hello?a=1&b=2"
echo "== anonymous non-browser client (expect 401; 302 is normal with the nginx error_page pattern)"
curl -s -o /dev/null -w "%{http_code}\n" "$P/hello"
echo "== sign in to NativeSSO"
CSRF=$(curl -s -c $J -b $J $NSSO/login | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//')
curl -s -o /dev/null -w "%{http_code}\n" -c $J -b $J --data-urlencode "csrf=$CSRF" --data-urlencode "username=$USERNAME" --data-urlencode "password=$PASSWORD" $NSSO/login
echo "== full browser flow (follow redirects)"
curl -s -L -c $J -b $J -H 'Accept: text/html' -w "\nfinal=%{http_code} %{url_effective}\n" "$P/hello?a=1&b=2" | python3 -c "
import sys,json
t=sys.stdin.read(); body,_,tail=t.rpartition('\nfinal=')
try:
    d=json.loads(body); h={k.lower():v for k,v in d['headers'].items()}
    print('upstream path:',d['path'])
    for k in ['X-Nativesso-User','X-Nativesso-Email','X-Nativesso-Groups','Remote-User','X-Forwarded-Host','Host']: print(' ',k,'=',h.get(k.lower()))
except Exception as e: print('NOT JSON:',body[:300])
print('final',tail.strip())"
echo "== second request with cookie + spoofed headers"
curl -s -c $J -b $J -H 'X-NativeSSO-User: evil' -H 'Remote-User: evil' -H 'X-NativeSSO-Groups: root' "$P/again" | python3 -c "
import sys,json; h={k.lower():v for k,v in json.load(sys.stdin)['headers'].items()}; print('  user=',h.get('x-nativesso-user'),' remote=',h.get('remote-user'),' groups=',h.get('x-nativesso-groups'))"
echo "== sign out then request (expect 302)"
curl -s -o /dev/null -c $J -b $J "$P/outpost.nativesso/sign_out"
curl -s -o /dev/null -w "%{http_code}\n" -c $J -b $J -H 'Accept: text/html' "$P/again"
