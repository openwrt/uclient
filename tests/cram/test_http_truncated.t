check that a chunked body cut off by a close or a stall is reported as an error:

  $ [ -n "$BUILD_BIN_DIR" ] && export PATH="$BUILD_BIN_DIR:$PATH"
  $ python3 "$TESTDIR/http_truncated.py" \
  >   valgrind --quiet --leak-check=full --error-exitcode=99 uclient-fetch
  complete: OK
  complete, with a trailer: OK
  cut inside a chunk: OK
  cut after the data of a chunk: OK
  cut before the first chunk: OK
  cut after a chunk: OK
  cut after a chunk, CRLF sent later: OK
  cut inside a chunk size: OK
  cut inside a chunk size sent later: OK
  stall after a chunk, CRLF sent later: OK
