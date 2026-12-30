check that a chunked body cut off by a close is reported as an error:

  $ [ -n "$BUILD_BIN_DIR" ] && export PATH="$BUILD_BIN_DIR:$PATH"
  $ python3 "$TESTDIR/http_truncated.py" \
  >   valgrind --quiet --leak-check=full --error-exitcode=99 uclient-fetch
  complete: OK
  cut inside a chunk: OK
  cut after the data of a chunk: OK
  cut before the first chunk: OK
