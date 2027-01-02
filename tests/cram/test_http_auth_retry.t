check the retry with credentials after a 401, also if the server refuses the new connection:

  $ [ -n "$BUILD_BIN_DIR" ] && export PATH="$BUILD_BIN_DIR:$PATH"
  $ python3 "$TESTDIR/http_auth_retry.py" \
  >   valgrind --quiet --leak-check=full --error-exitcode=99 uclient-fetch 2>/dev/null
  retry accepted: exit 0, body 'hello'
  retry refused: exit 4, body ''
