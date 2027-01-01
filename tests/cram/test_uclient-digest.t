check the parsing of Digest challenges:

  $ [ -n "$BUILD_BIN_DIR" ] && export PATH="$BUILD_BIN_DIR:$PATH"
  $ alias uc='valgrind --quiet --leak-check=full uclient-fetch'

  $ python3 "$TESTDIR/digest_server.py" port > /dev/null 2>&1 &
  $ server_pid=$!
  $ for i in $(seq 100); do [ -f port ] && break; sleep 0.1; done
  $ url="http://127.0.0.1:$(cat port)"

a valid challenge is answered:

  $ uc -q -O - $url/plain
  realm="test"

an escaped quote is part of the value:

  $ uc -q -O - $url/escaped-quote
  realm="te\"st"

a backslash at the end of the challenge does not escape the string terminator:

  $ uc -q -O - $url/realm-backslash
  [8]

  $ uc -q -O - $url/nonce-backslash
  [8]

a redirect to a URL with control characters in the credentials is not followed:

  $ uc -q -O - $url/control-chars
  [8]

  $ uc -O - $url/control-chars 2>&1 | grep error
  HTTP error 302

  $ kill $server_pid
