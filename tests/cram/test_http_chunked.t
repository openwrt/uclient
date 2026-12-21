Chunked responses accept valid lengths and report invalid lengths as errors:

  $ python3 "$TESTDIR/http_chunked.py" \
  >   valgrind --quiet --leak-check=full --error-exitcode=99 "$BUILD_BIN_DIR/uclient-fetch"
  /valid: OK
  /invalid: OK
  /negative: OK
  /overflow: OK
