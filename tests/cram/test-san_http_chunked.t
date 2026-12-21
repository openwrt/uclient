Chunked responses accept valid lengths and report invalid lengths as errors:

  $ python3 "$TESTDIR/http_chunked.py" "$BUILD_BIN_DIR/uclient-fetch-san"
  /valid: OK
  /invalid: OK
  /negative: OK
  /overflow: OK
