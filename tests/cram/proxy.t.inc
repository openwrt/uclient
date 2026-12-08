start loopback proxy and origin listeners:

  $ for tool in openssl socat; do
  >   if ! command -v "$tool" >/dev/null; then
  >     printf '%s is required for the proxy tests\n' "$tool"
  >     exit 1
  >   fi
  > done
  $ : > listeners
  $ cleanup() {
  >   xargs kill < listeners 2>/dev/null || true
  >   rm -f tls.crt tls.key proxy.crt proxy.key tunnel-ca.crt
  > }
  $ trap cleanup EXIT
  $ (
  >   umask 077
  >   for cert in tls proxy; do
  >     openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 \
  >       -subj "/CN=localhost/OU=$cert" -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  >       -keyout "$cert.key" -out "$cert.crt" || exit 1
  >   done
  >   cat tls.crt proxy.crt > tunnel-ca.crt
  > ) 2>tls-setup.log || {
  >   cat tls-setup.log >&2
  >   exit 1
  > }
  $ proxy_user=$(openssl rand -hex 8)
  $ proxy_pass=$(openssl rand -hex 12)
  $ second_user=$(openssl rand -hex 8)
  $ second_pass=$(openssl rand -hex 12)
  $ origin_user=$(openssl rand -hex 8)
  $ origin_pass=$(openssl rand -hex 12)
  $ PROXY_BASIC="Basic $(printf '%s:%s@' "$proxy_user" "$proxy_pass" | openssl base64 -A)"
  $ SECOND_BASIC="Basic $(printf '%s:%s' "$second_user" "$second_pass" | openssl base64 -A)"
  $ ORIGIN_BASIC="Basic $(printf '%s:%s' "$origin_user" "$origin_pass" | openssl base64 -A)"
  $ export PROXY_BASIC SECOND_BASIC ORIGIN_BASIC
  $ bash <<'BASH'
  > set -e
  > proxy_reply() {
  >   local name=$PROXY_LISTENER method target line path location='' status=302 body
  >   local auth='' proxy_auth='' host='' range=''
  >   local copies=1 length i
  >   read -r method target _ || return
  >   while IFS= read -r line && [[ $line != $'\r' ]]; do
  >     line=${line%$'\r'}
  >     case "${line,,}" in
  >       authorization:*) auth=${line#*: } ;;
  >       proxy-authorization:*) proxy_auth=${line#*: } ;;
  >       cookie:*) ;;
  >       range:*) range=${line#*: }; continue ;;
  >       host:*)
  >         host=${line#*: }
  >         printf '%s\n' "$line" >> "$name.hosts"
  >         continue
  >         ;;
  >       *) continue ;;
  >     esac
  >     printf '%s\n' "$line" >> "$name.auth"
  >   done
  >   if [[ $method == POST ]]; then
  >     while IFS= read -r line && [[ $line != $'0\r' ]]; do
  >       IFS= read -r -N "$((16#${line%$'\r'} + 2))" line || return
  >     done
  >     IFS= read -r line || return
  >   fi
  >   printf '%s %s\n' "$method" "$target" >> "$name.requests"
  >   if [[ $method == CONNECT ]]; then
  >     case "$target" in
  >       "auth.localhost:$TUNNEL_PORT")
  >         if [[ $proxy_auth != "$PROXY_BASIC" ]]; then
  >           printf 'HTTP/1.1 407 Proxy Authentication Required\r\n'
  >           printf 'Proxy-Authenticate: Basic realm="proxy"\r\nContent-Length: 0\r\n\r\n'
  >           return
  >         fi
  >         ;;
  >       "wrong.test:$TUNNEL_PORT") ;;
  >       "localhost:$TUNNEL_PORT"|"127.0.0.1:$TUNNEL_PORT"|"[::1]:$TUNNEL_PORT"|localhost:443) ;;
  >       *)
  >         printf 'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n'
  >         return
  >         ;;
  >     esac
  >     printf 'HTTP/1.1 200 Connection Established\r\n\r\n'
  >     exec socat STDIO "TCP4:127.0.0.1:$TUNNEL_PORT"
  >   fi
  >   path=$target
  >   case "$target" in
  >     http://*|https://*) path=/${target#*://*/} ;;
  >   esac
  >   case "$name:$path" in
  >     lower:/proxy-auth)
  >       if [[ $proxy_auth != "$PROXY_BASIC" ]]; then
  >         printf 'HTTP/1.1 407 Proxy Authentication Required\r\n'
  >         printf 'Proxy-Authenticate: Basic realm="proxy"\r\nContent-Length: 0\r\n\r\n'
  >         return
  >       fi
  >       if [[ $auth != "$ORIGIN_BASIC" ]]; then
  >         printf 'HTTP/1.1 401 Unauthorized\r\n'
  >         printf 'WWW-Authenticate: Basic realm="origin"\r\nContent-Length: 0\r\n\r\n'
  >         return
  >       fi
  >       ;;
  >     lower:/to-direct|tls:/to-http) location=http://127.0.0.1:1922/lorem ;;
  >     tls:/to-http-same-port) location="http://$host/lorem" ;;
  >     lower:/to-direct-origin) location="http://127.0.0.1:$DIRECT_PORT/to-proxy" ;;
  >     lower:/to-https) location="https://localhost:$TUNNEL_PORT/lorem" ;;
  >     lower:/to-resume-https)
  >       status=303
  >       location="https://localhost:$TUNNEL_PORT/resume"
  >       ;;
  >     lower:/dir/start) location='end?value=1' ;;
  >     lower:/loop) location=/loop ;;
  >     lower:/invalid) location='https://[::1/lorem' ;;
  >     tls:/large) copies=80 ;;
  >     origin:/to-proxy) location=//localhost:1922/from-direct ;;
  >     origin:/same-origin-auth) location="http://$host/origin-auth" ;;
  >     origin:/other-origin) location="http://127.0.0.1:$REDIRECT_PORT/lorem" ;;
  >     origin:/other-origin-auth) location="//127.0.0.1:$REDIRECT_PORT/origin-challenge" ;;
  >     origin:/origin-auth)
  >       if [[ $auth != "$ORIGIN_BASIC" ]]; then
  >         printf 'HTTP/1.1 401 Unauthorized\r\n'
  >         printf 'WWW-Authenticate: Basic realm="origin"\r\nContent-Length: 0\r\n\r\n'
  >         return
  >       fi
  >       ;;
  >     origin:/resume|tls:/resume)
  >       if [[ -n $range ]]; then
  >         printf 'HTTP/1.1 204 No Content\r\n\r\n'
  >         return
  >       fi
  >       ;;
  >     upper:/origin-challenge)
  >       printf 'HTTP/1.1 401 Unauthorized\r\n'
  >       printf 'WWW-Authenticate: Basic realm="other-origin"\r\nContent-Length: 0\r\n\r\n'
  >       return
  >       ;;
  >     origin:/dir/start) location=lorem ;;
  >     origin:/change-method)
  >       status=303
  >       location=/lorem
  >       ;;
  >     origin:/keep-method)
  >       status=307
  >       location=/lorem
  >       ;;
  >   esac
  >   if [[ -n $location ]]; then
  >     printf 'HTTP/1.1 %s Redirect\r\nLocation: %s\r\nContent-Length: 0\r\n\r\n' \
  >       "$status" "$location"
  >   elif [[ $name == lower || $name == upper ]]; then
  >     printf -v body '%s %s\n' "$name" "$target"
  >     printf 'HTTP/1.1 200 OK\r\nContent-Length: %s\r\n\r\n%s' "${#body}" "$body"
  >   else
  >     length=$(wc -c < "$TESTDIR/server/lorem")
  >     printf 'HTTP/1.1 200 OK\r\nContent-Length: %s\r\n\r\n' "$((length * copies))"
  >     if [[ $method != HEAD ]]; then
  >       for ((i = 0; i < copies; i++)); do
  >         cat "$TESTDIR/server/lorem"
  >       done
  >     fi
  >   fi
  > }
  > export -f proxy_reply
  > start_listener() {
  >   local name=$1 address=$2 url=$3 pid port attempt
  >   : > "$name.log"
  >   PROXY_LISTENER=$name socat -d -d "$address,reuseaddr,fork" \
  >     EXEC:'bash -c proxy_reply' 2> "$name.log" &
  >   pid=$!
  >   printf '%s\n' "$pid" >> listeners
  >   for ((attempt = 0; attempt < 100; attempt++)); do
  >     port=$(sed -n 's/.*listening on .*:\([0-9][0-9]*\)$/\1/p' "$name.log")
  >     if [[ -n $port ]]; then
  >       listener_port=$port
  >       printf "%s='%s:%s'\n" "$name" "$url" "$port" >> endpoints
  >       return
  >     fi
  >     kill -0 "$pid" 2>/dev/null || break
  >     sleep 0.02
  >   done
  >   cat "$name.log" >&2
  >   return 1
  > }
  > start_listener tls OPENSSL-LISTEN:0,bind=127.0.0.1,cert=tls.crt,key=tls.key,verify=0 \
  >   https://127.0.0.1
  > export TUNNEL_PORT=$listener_port
  > start_listener upper TCP4-LISTEN:0,bind=127.0.0.1 http://127.0.0.1
  > export REDIRECT_PORT=$listener_port
  > start_listener origin TCP4-LISTEN:0,bind=127.0.0.1 http://127.0.0.1
  > export DIRECT_PORT=$listener_port
  > start_listener lower TCP4-LISTEN:0,bind=127.0.0.1 http://127.0.0.1
  > start_listener ipv6 'TCP6-LISTEN:0,bind=[::1]' 'http://[::1]'
  > start_listener secure OPENSSL-LISTEN:0,bind=127.0.0.1,cert=proxy.crt,key=proxy.key,verify=0 \
  >   https://localhost
  > BASH
  $ . ./endpoints
  $ unset http_proxy HTTP_PROXY https_proxy HTTPS_PROXY \
  >   no_proxy NO_PROXY all_proxy ALL_PROXY REQUEST_METHOD
  $ fetch() {
  >   set -- "${UCLIENT_FETCH:-uclient-fetch}" -q -T 3 -O - "$@"
  >   if [ "${UCLIENT_VALGRIND:-0}" = 1 ]; then
  >     set -- valgrind --quiet --leak-check=full "$@"
  >   fi
  >   "$@"
  > }
  $ expect_lorem() {
  >   fetch "$@" > download && cmp "$TESTDIR/server/lorem" download
  > }
  $ expect_lines() (
  >   output_file=$1
  >   shift
  >   printf '%s\n' "$@" | cmp "$output_file" -
  > )
  $ http_url=http://127.0.0.1:1922/lorem
  $ https_url=https://localhost:${tls##*:}/lorem

check command-line destinations without a scheme default to HTTP:

  $ http_proxy=$lower fetch example.test
  lower http://example.test
  $ http_proxy=$lower no_proxy=127.0.0.1 fetch 127.0.0.1:1922/lorem \
  >   'example.test/lorem?next=https://example.test/' > download
  $ { cat "$TESTDIR/server/lorem"; printf 'lower http://example.test/lorem?next=https://example.test/\n'; } \
  >   > expected
  $ cmp expected download

check proxy aliases, precedence and direct HTTP:

  $ expect_lorem "$http_url"
  $ http_proxy=$lower fetch "$http_url"
  lower http://127.0.0.1:1922/lorem
  $ HTTP_PROXY=$upper fetch "$http_url"
  upper http://127.0.0.1:1922/lorem
  $ http_proxy=$lower HTTP_PROXY=$upper fetch "$http_url"
  lower http://127.0.0.1:1922/lorem
  $ http_proxy= HTTP_PROXY=$upper fetch "$http_url"
  upper http://127.0.0.1:1922/lorem
  $ https_proxy=$lower expect_lorem --ca-certificate=tls.crt "$https_url"
  $ tail -n 1 lower.requests
  CONNECT localhost:* (glob)
  $ HTTPS_PROXY=$upper expect_lorem --ca-certificate=tls.crt "$https_url"
  $ tail -n 1 upper.requests
  CONNECT localhost:* (glob)
  $ https_proxy=$lower HTTPS_PROXY=$upper expect_lorem --ca-certificate=tls.crt "$https_url"
  $ tail -n 1 lower.requests
  CONNECT localhost:* (glob)
  $ https_proxy= HTTPS_PROXY=$upper expect_lorem --ca-certificate=tls.crt "$https_url"
  $ tail -n 1 upper.requests
  CONNECT localhost:* (glob)
  $ https_proxy=$lower expect_lorem "$http_url"
  $ http_proxy= HTTP_PROXY= expect_lorem "$http_url"
  $ http_proxy=$lower https_proxy=$upper fetch --ca-certificate=tls.crt "$http_url" "$https_url" > download
  $ { printf 'lower http://127.0.0.1:1922/lorem\n'; cat "$TESTDIR/server/lorem"; } > expected
  $ cmp expected download

check proxy credentials and origin authentication:

  $ lower_auth="http://$proxy_user:$proxy_pass%40@${lower#http://}"
  $ upper_auth="http://$second_user:$second_pass@${upper#http://}"
  $ tls_auth="https://$proxy_user:$proxy_pass%40@${tls#https://}"
  $ http_proxy=$lower fetch http://127.0.0.1:1922/proxy-auth
  [8]
  $ http_proxy=$lower_auth fetch --user="$origin_user" --password="$origin_pass" \
  >   http://127.0.0.1:1922/proxy-auth
  lower http://127.0.0.1:1922/proxy-auth
  $ expect_lines lower.auth "Proxy-Authorization: $PROXY_BASIC" \
  >   "Proxy-Authorization: $PROXY_BASIC" "Authorization: $ORIGIN_BASIC"

  $ : > lower.requests
  $ : > lower.auth
  $ http_proxy=$lower_auth fetch "http://$origin_user:$origin_pass@127.0.0.1:1922/proxy-auth"
  lower http://127.0.0.1:1922/proxy-auth
  $ expect_lines lower.requests 'GET http://127.0.0.1:1922/proxy-auth' \
  >   'GET http://127.0.0.1:1922/proxy-auth'
  $ expect_lines lower.auth "Proxy-Authorization: $PROXY_BASIC" \
  >   "Proxy-Authorization: $PROXY_BASIC" "Authorization: $ORIGIN_BASIC"

check proxy credentials on TLS, redirects and bypassed requests:

  $ http_proxy=$tls_auth expect_lorem --no-check-certificate "$http_url"
  $ expect_lines tls.auth "Proxy-Authorization: $PROXY_BASIC"
  $ http_proxy=$lower_auth https_proxy=$upper_auth \
  >   expect_lorem --ca-certificate=tls.crt http://127.0.0.1:1922/to-https
  $ test "$(tail -n 1 lower.auth)" = "Proxy-Authorization: $PROXY_BASIC"
  $ expect_lines upper.auth "Proxy-Authorization: $SECOND_BASIC"
  $ test "$(wc -l < tls.auth)" -eq 1
  $ http_proxy=$lower_auth no_proxy=127.0.0.1 \
  >   fetch http://localhost:1922/first "$origin/lorem" > download
  $ {
  >   printf 'lower http://localhost:1922/first\n'
  >   cat "$TESTDIR/server/lorem"
  > } > expected
  $ cmp expected download
  $ test ! -s origin.auth

check an explicit proxy authorization header takes precedence:

  $ : > lower.auth
  $ http_proxy=$lower_auth fetch --header="proxy-authorization: $SECOND_BASIC" "$http_url"
  lower http://127.0.0.1:1922/lorem
  $ expect_lines lower.auth "proxy-authorization: $SECOND_BASIC"

check HTTP_PROXY handling under CGI:

  $ REQUEST_METHOD=GET HTTP_PROXY=$upper expect_lorem "$http_url"
  $ REQUEST_METHOD=GET http_proxy=$lower HTTP_PROXY=$upper fetch "$http_url"
  lower http://127.0.0.1:1922/lorem
  $ REQUEST_METHOD= HTTP_PROXY=$upper expect_lorem "$http_url"
  $ REQUEST_METHOD= http_proxy=$lower HTTP_PROXY=$upper fetch "$http_url"
  lower http://127.0.0.1:1922/lorem
  $ REQUEST_METHOD= HTTPS_PROXY=$upper expect_lorem --ca-certificate=tls.crt "$https_url"
  $ tail -n 1 upper.requests
  CONNECT localhost:* (glob)

check bypass lists, precedence and host name matching:

  $ http_proxy=$lower no_proxy=127.0.0.1 expect_lorem "$http_url"
  $ http_proxy=$lower NO_PROXY=127.0.0.1 expect_lorem "$http_url"
  $ http_proxy=$lower no_proxy=127.0.0.1 NO_PROXY=unmatched.test expect_lorem "$http_url"
  $ http_proxy=$lower no_proxy=unmatched.test NO_PROXY=127.0.0.1 fetch "$http_url"
  lower http://127.0.0.1:1922/lorem
  $ http_proxy=$lower no_proxy= NO_PROXY=127.0.0.1 expect_lorem "$http_url"
  $ http_proxy=$lower no_proxy= NO_PROXY= fetch "$http_url"
  lower http://127.0.0.1:1922/lorem
  $ http_proxy=$lower no_proxy="$(printf ' , ,\t')" fetch "$http_url"
  lower http://127.0.0.1:1922/lorem
  $ http_proxy=$lower no_proxy="$(printf ' \t * \n ')" expect_lorem "$http_url"
  $ http_proxy=$lower no_proxy="$(printf ',, unmatched.test, \t.LoCaLhOsT \n,')" \
  >   expect_lorem "http://$origin_user:$origin_pass@localhost:1922/lorem?arg=1"
  $ http_proxy=$lower no_proxy=127.0.0.1 expect_lorem "$origin?arg=1"
  $ tail -n 1 origin.requests
  GET /?arg=1

check subdomain and IPv6 matching with a port:

An unknown service makes the direct subdomain attempt fail before DNS.

  $ subdomain=http://api.example.test:uclient-test-unknown/lorem
  $ lookalike=http://otherexample.test:uclient-test-unknown/lorem
  $ http_proxy=$lower fetch "$subdomain"
  lower http://api.example.test:uclient-test-unknown/lorem
  $ http_proxy=$lower no_proxy=example.test fetch "$subdomain"
  Failed to send request: * (glob)
  [4]
  $ http_proxy=$lower no_proxy=.ExAmPlE.TeSt fetch "$subdomain"
  Failed to send request: * (glob)
  [4]
  $ http_proxy=$lower no_proxy=example.test fetch "$lookalike"
  lower http://otherexample.test:uclient-test-unknown/lorem
  $ http_proxy=$lower no_proxy=.ExAmPlE.TeSt fetch "$lookalike"
  lower http://otherexample.test:uclient-test-unknown/lorem
  $ http_proxy=$lower no_proxy=::1 expect_lorem "$ipv6/lorem"
  $ http_proxy=$lower no_proxy='[0:0:0:0:0:0:0:1]' expect_lorem "$ipv6/lorem"
  $ http_proxy=$lower no_proxy=::2 fetch "$ipv6/lorem" > download
  $ test "$(cat download)" = "lower $ipv6/lorem"

check direct HTTPS, HTTPS bypass and HTTPS proxy transport:

  $ expect_lorem --no-check-certificate "$tls/lorem"
  $ http_proxy=$lower expect_lorem --no-check-certificate "$tls/lorem"
  $ https_proxy= HTTPS_PROXY= expect_lorem --no-check-certificate "$tls/lorem"
  $ https_proxy=$lower no_proxy=unmatched.test expect_lorem --no-check-certificate "$tls/lorem"
  $ tail -n 1 lower.requests
  CONNECT 127.0.0.1:* (glob)
  $ https_proxy=$lower no_proxy=127.0.0.1 expect_lorem --no-check-certificate "$tls/lorem"
  $ https_proxy=$lower NO_PROXY=127.0.0.1 expect_lorem --no-check-certificate "$tls/lorem"
  $ http_proxy=$tls expect_lorem --no-check-certificate "$http_url"
  $ tail -n 1 tls.requests
  GET http://127.0.0.1:1922/lorem

check CONNECT authority, TLS to the origin and proxy authentication:

  $ https_proxy=$lower expect_lorem --ca-certificate=tls.crt https://localhost/lorem
  $ tail -n 1 lower.requests
  CONNECT localhost:443
  $ tail -n 1 tls.requests
  GET /lorem
  $ https_proxy=$lower expect_lorem --no-check-certificate "https://[::1]:${tls##*:}/lorem"
  $ tail -n 1 lower.requests
  CONNECT [::1]:* (glob)
  $ https_proxy=$lower expect_lorem --ca-certificate=tls.crt --post-data=data "$https_url"
  $ tail -n 1 tls.requests
  POST /lorem
  $ https_proxy=$secure expect_lorem --ca-certificate=tunnel-ca.crt "$https_url"
  $ tail -n 1 secure.requests
  CONNECT localhost:* (glob)
  $ origin_requests=$(wc -l < tls.requests)
  $ proxy_requests=$(wc -l < secure.requests)
  $ https_proxy=$secure fetch --ca-certificate=proxy.crt "$https_url" 2> cert-error
  [5]
  $ test "$(wc -l < secure.requests)" -eq "$((proxy_requests + 1))"
  $ test "$(wc -l < tls.requests)" -eq "$origin_requests"
  $ https_proxy="https://$proxy_user:$proxy_pass%40@${secure#https://}" \
  >   fetch --ca-certificate=tls.crt "$https_url" 2> cert-error
  [5]
  $ test "$(wc -l < secure.requests)" -eq "$((proxy_requests + 1))"
  $ https_proxy=$lower fetch --ca-certificate=tls.crt "https://wrong.test:${tls##*:}/lorem" 2> cert-error
  [5]
  $ test "$(wc -l < tls.requests)" -eq "$origin_requests"
  $ https_proxy=$lower fetch --no-check-certificate "https://auth.localhost:${tls##*:}/lorem"
  [8]
  $ https_proxy=$lower_auth expect_lorem --no-check-certificate "https://auth.localhost:${tls##*:}/lorem"
  $ test "$(tail -n 1 lower.auth)" = "Proxy-Authorization: $PROXY_BASIC"
  $ test "$(wc -l < tls.auth)" -eq 1

check explicit proxy and origin authorization stay on their respective requests:

  $ : > lower.auth
  $ : > tls.auth
  $ https_proxy=$lower_auth expect_lorem --ca-certificate=tls.crt \
  >   --header="Proxy-Authorization: $SECOND_BASIC" \
  >   --header="Authorization: $ORIGIN_BASIC" "$https_url"
  $ expect_lines lower.auth "Proxy-Authorization: $SECOND_BASIC"
  $ expect_lines tls.auth "Authorization: $ORIGIN_BASIC"

check a refused CONNECT ends the request before sending origin credentials:

  $ : > lower.requests
  $ : > lower.auth
  $ https_proxy=$lower fetch --header="Authorization: $ORIGIN_BASIC" https://127.0.0.1:1922/lorem
  [8]
  $ expect_lines lower.requests 'CONNECT 127.0.0.1:1922'
  $ test ! -s lower.auth

check multi-buffer downloads and uploads through CONNECT:

  $ for block in $(seq 80); do cat "$TESTDIR/server/lorem"; done > transfer
  $ https_proxy=$lower fetch --ca-certificate=tls.crt "${https_url%/lorem}/large" > download
  $ cmp transfer download
  $ https_proxy=$secure expect_lorem --ca-certificate=tunnel-ca.crt --post-file=transfer "$https_url"
  $ tail -n 1 tls.requests
  POST /lorem

check proxy disable options and alternating routes:

  $ http_proxy=$lower expect_lorem --no-proxy "$http_url"
  $ http_proxy=$lower expect_lorem --proxy=off "$http_url"
  $ http_proxy=$lower expect_lorem -Y off "$http_url"
  $ http_proxy=$lower no_proxy=127.0.0.1 \
  >   fetch http://localhost:1922/first "$http_url" http://localhost:1922/last > download
  $ {
  >   printf 'lower http://localhost:1922/first\n'
  >   cat "$TESTDIR/server/lorem"
  >   printf 'lower http://localhost:1922/last\n'
  > } > expected
  $ cmp expected download

check redirects across the bypass boundary and between schemes:

  $ http_proxy=$lower https_proxy=$upper no_proxy=127.0.0.1 \
  >   expect_lorem http://localhost:1922/to-direct
  $ http_proxy=$lower https_proxy=$upper no_proxy=127.0.0.1 fetch "$origin/to-proxy"
  lower http://localhost:1922/from-direct
  $ http_proxy=$lower https_proxy=$upper expect_lorem --ca-certificate=tls.crt http://127.0.0.1:1922/to-https
  $ http_proxy=$lower https_proxy=$upper fetch --ca-certificate=tls.crt "${https_url%/lorem}/to-http"
  lower http://127.0.0.1:1922/lorem
  $ http_proxy=$lower no_proxy=127.0.0.1 expect_lorem "$origin/dir/start"
  $ tail -n 1 origin.requests
  GET /dir/lorem
  $ http_proxy=$lower fetch http://127.0.0.1:1922/dir/start
  lower http://127.0.0.1:1922/dir/end?value=1

check same-origin redirects retain credentials:

  $ : > origin.auth
  $ expect_lorem --user="$origin_user" --password="$origin_pass" "$origin/same-origin-auth"
  $ expect_lines origin.auth "Authorization: $ORIGIN_BASIC"
  $ : > origin.auth
  $ expect_lorem --header="Authorization: $ORIGIN_BASIC" --header="Cookie: session=$origin_pass" \
  >   "$origin/same-origin-auth"
  $ expect_lines origin.auth "Authorization: $ORIGIN_BASIC" "Cookie: session=$origin_pass" \
  >   "Authorization: $ORIGIN_BASIC" "Cookie: session=$origin_pass"

check cross-origin redirects drop inherited credentials and rebuild Host:

  $ : > upper.requests
  $ : > upper.auth
  $ fetch --user="$origin_user" --password="$origin_pass" "$origin/other-origin-auth"
  [8]
  $ expect_lines upper.requests 'GET /origin-challenge'
  $ test ! -s upper.auth

  $ : > upper.requests
  $ fetch "http://$origin_user:$origin_pass@${origin#http://}/other-origin-auth"
  [8]
  $ expect_lines upper.requests 'GET /origin-challenge'
  $ test ! -s upper.auth

  $ : > upper.hosts
  $ fetch --header="authorization: $ORIGIN_BASIC" --header="cookie: session=$origin_pass" \
  >   --header='host: original.invalid' "$origin/other-origin"
  upper /lorem
  $ test ! -s upper.auth
  $ expect_lines upper.hosts "Host: ${upper#http://}"

  $ : > lower.auth
  $ : > tls.auth
  $ https_proxy=$upper http_proxy=$lower fetch --ca-certificate=tls.crt \
  >   --header="Authorization: $ORIGIN_BASIC" --header="Cookie: session=$origin_pass" \
  >   "${https_url%/lorem}/to-http-same-port" > download
  $ test "$(cat download)" = "lower http://${https_url#https://}"
  $ expect_lines tls.auth "Authorization: $ORIGIN_BASIC" "Cookie: session=$origin_pass"
  $ test ! -s lower.auth

check redirects between proxy endpoints and through a direct route scope proxy credentials:

  $ : > lower.auth
  $ http_proxy=$lower fetch --header="Proxy-Authorization: $SECOND_BASIC" http://127.0.0.1:1922/dir/start
  lower http://127.0.0.1:1922/dir/end?value=1
  $ expect_lines lower.auth "Proxy-Authorization: $SECOND_BASIC" "Proxy-Authorization: $SECOND_BASIC"

  $ : > lower.auth
  $ : > upper.auth
  $ http_proxy=$lower https_proxy=$upper_auth expect_lorem --ca-certificate=tls.crt \
  >   --header="Proxy-Authorization: $PROXY_BASIC" http://127.0.0.1:1922/to-https
  $ expect_lines lower.auth "Proxy-Authorization: $PROXY_BASIC"
  $ expect_lines upper.auth "Proxy-Authorization: $SECOND_BASIC"

  $ : > lower.auth
  $ : > origin.auth
  $ http_proxy=$lower_auth no_proxy=127.0.0.1 fetch \
  >   --header="Proxy-Authorization: $SECOND_BASIC" http://localhost:1922/to-direct-origin
  lower http://localhost:1922/from-direct
  $ expect_lines lower.auth "Proxy-Authorization: $SECOND_BASIC" "Proxy-Authorization: $PROXY_BASIC"
  $ test ! -s origin.auth

check a resume retry after a redirect keeps the active method and credential scope:

  $ printf partial > index.html
  $ : > lower.auth
  $ : > upper.requests
  $ : > upper.auth
  $ : > tls.requests
  $ : > tls.auth
  $ http_proxy=$lower https_proxy=$upper_auth expect_lorem --continue --post-data="$origin_pass" \
  >   --ca-certificate=tls.crt --header="Authorization: $ORIGIN_BASIC" \
  >   --header="Cookie: session=$origin_pass" --header="Proxy-Authorization: $PROXY_BASIC" \
  >   http://127.0.0.1:1922/to-resume-https
  $ expect_lines lower.auth "Authorization: $ORIGIN_BASIC" "Cookie: session=$origin_pass" \
  >   "Proxy-Authorization: $PROXY_BASIC"
  $ expect_lines upper.requests "CONNECT localhost:${tls##*:}" "CONNECT localhost:${tls##*:}"
  $ expect_lines upper.auth "Proxy-Authorization: $SECOND_BASIC" "Proxy-Authorization: $SECOND_BASIC"
  $ expect_lines tls.requests 'GET /resume' 'GET /resume'
  $ test ! -s tls.auth

  $ printf partial > resume
  $ : > origin.requests
  $ : > origin.auth
  $ expect_lorem --continue --header="Authorization: $ORIGIN_BASIC" "$origin/resume"
  $ expect_lines origin.requests 'GET /resume' 'GET /resume'
  $ expect_lines origin.auth "Authorization: $ORIGIN_BASIC" "Authorization: $ORIGIN_BASIC"

check redirect methods and limit:

  $ http_proxy=$lower no_proxy=127.0.0.1 expect_lorem --post-data=data "$origin/change-method"
  $ tail -n 2 origin.requests
  POST /change-method
  GET /lorem
  $ http_proxy=$lower no_proxy=127.0.0.1 fetch --spider "$origin/change-method"
  $ tail -n 2 origin.requests
  HEAD /change-method
  HEAD /lorem
  $ http_proxy=$lower no_proxy=127.0.0.1 expect_lorem --post-data=data "$origin/keep-method"
  $ tail -n 2 origin.requests
  POST /keep-method
  POST /lorem
  $ http_proxy=$lower fetch http://127.0.0.1:1922/loop
  [8]
  $ grep -cFx 'GET http://127.0.0.1:1922/loop' lower.requests
  11

check invalid URL and proxy setup:

  $ fetch ftp://127.0.0.1:1922/lorem
  Failed to allocate uclient context
  [1]
  $ fetch https:/127.0.0.1:1922/lorem
  Failed to allocate uclient context
  [1]
  $ http_proxy=$lower https_proxy=invalid-proxy fetch "$https_url"
  Failed to set URL 'https://localhost:*/lorem' (glob)
  [1]
  $ : > lower.requests
  $ http_proxy=$lower https_proxy=invalid-proxy fetch "$http_url" "$https_url" > download
  Failed to set URL 'https://localhost:*/lorem' (glob)
  [1]
  $ cat download lower.requests
  lower http://127.0.0.1:1922/lorem
  GET http://127.0.0.1:1922/lorem
  $ : > lower.requests
  $ http_proxy=$lower https_proxy=invalid-proxy fetch http://127.0.0.1:1922/invalid
  [8]
  $ cat lower.requests
  GET http://127.0.0.1:1922/invalid
  $ : > lower.requests
  $ http_proxy=$lower https_proxy=invalid-proxy fetch http://127.0.0.1:1922/to-https
  [8]
  $ cat lower.requests
  GET http://127.0.0.1:1922/to-https
