check a second request on a connection that is still open or that the server has closed:

  $ [ -n "$BUILD_BIN_DIR" ] && export PATH="$BUILD_BIN_DIR:$PATH"
  $ python3 "$TESTDIR/http_reconnect.py" \
  >   valgrind --quiet --leak-check=full --error-exitcode=99 http-reconnect
  kept open:
  request 1: complete
  request 2: complete
  connections: 1
  kept open, chunked:
  request 1: complete
  request 2: complete
  connections: 1
  kept open, empty line before the response:
  request 1: complete
  request 2: complete
  connections: 1
  kept open, chunked with a trailer:
  request 1: complete
  request 2: complete
  connections: 1
  closed instead of a second response:
  request 1: complete
  request 2: cut off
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
