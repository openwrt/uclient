check that a second request does not use a connection that the server has closed:

  $ [ -n "$BUILD_BIN_DIR" ] && export PATH="$BUILD_BIN_DIR:$PATH"
  $ python3 "$TESTDIR/http_reconnect.py" \
  >   valgrind --quiet --leak-check=full --error-exitcode=99 http-reconnect
  kept open:
  request 1: complete
  request 2: complete
  connections: 1
  closed after a complete response:
  request 1: complete
  request 2: complete
  connections: 2
  closed inside a chunk:
  request 1: cut off
  request 2: complete
  connections: 2
  closed after a chunk:
  request 1: cut off
  request 2: complete
  connections: 2
