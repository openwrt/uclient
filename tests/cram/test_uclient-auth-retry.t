check the authenticated retry after a 401 response:

  $ [ -n "$BUILD_BIN_DIR" ] && export PATH="$BUILD_BIN_DIR:$PATH"
  $ alias uc='valgrind --quiet --leak-check=full uclient-fetch --user=user --password=pass'

  $ python3 "$TESTDIR/digest_server.py" port > /dev/null 2>&1 &
  $ server_pid=$!
  $ for i in $(seq 100); do [ -f port ] && break; sleep 0.1; done
  $ url="http://127.0.0.1:$(cat port)"

the request is sent again with credentials:

  $ uc -q -O - $url/401/basic
  Basic dXNlcjpwYXNz

  $ uc -q -O - $url/401/plain
  realm="test"

the 401 response is reported when the challenge can not be answered:

  $ uc -q -O - $url/401/nonce-backslash
  [8]

  $ uc -O - $url/401/nonce-backslash 2>&1 | grep -v ^Connecting | sed "s,$url,,"
  Downloading '/401/nonce-backslash'
  HTTP error 401

  $ uc -O - $url/401/no-qop 2>&1 | grep -v ^Connecting | sed "s,$url,,"
  Downloading '/401/no-qop'
  HTTP error 401

a server that does not accept a second connection is reported as an error:

  $ uc -O - $url/401-and-close 2>&1 | grep -v ^Connecting | sed "s,$url,,"
  Downloading '/401-and-close'
  Connection error: Connection failed

  $ kill $server_pid
