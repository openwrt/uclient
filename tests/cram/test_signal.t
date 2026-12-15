Check that SIGTERM preserves signal termination and partial output:

  $ [ -n "$BUILD_BIN_DIR" ] && export PATH="$BUILD_BIN_DIR:$PATH"
  $ python3 - <<'PY'
  > import http.server
  > import shutil
  > from pathlib import Path
  > import signal
  > import subprocess
  > import threading
  > import time
  > class SlowHandler(http.server.BaseHTTPRequestHandler):
  >     def do_GET(self):
  >         self.send_response(200)
  >         self.send_header("Content-Length", "1048576")
  >         self.end_headers()
  >         try:
  >             for _ in range(1024):
  >                 self.wfile.write(b"x" * 1024)
  >                 self.wfile.flush()
  >                 time.sleep(0.02)
  >         except (BrokenPipeError, ConnectionResetError):
  >             return
  >     def log_message(self, *args):
  >         pass
  > output = Path("sigterm.part")
  > binary = shutil.which("uclient-fetch")
  > if binary is None:
  >     raise RuntimeError("uclient-fetch not found in PATH")
  > with http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler) as server:
  >     thread = threading.Thread(target=server.serve_forever, daemon=True)
  >     thread.start()
  >     process = subprocess.Popen([
  >         binary, "-4", "--proxy=off", "-q", "-O", str(output),
  >         f"http://127.0.0.1:{server.server_port}/slow",
  >     ])
  >     try:
  >         for _ in range(100):
  >             if output.exists() and output.stat().st_size >= 4096:
  >                 break
  >             if process.poll() is not None:
  >                 raise RuntimeError(f"uclient-fetch exited early: {process.returncode}")
  >             time.sleep(0.05)
  >         else:
  >             raise RuntimeError("timed out waiting for partial output")
  >         process.send_signal(signal.SIGTERM)
  >         status = process.wait(timeout=5)
  >         if status != -signal.SIGTERM:
  >             raise RuntimeError(f"uclient-fetch status: {status}")
  >         if not 0 < output.stat().st_size < 1048576:
  >             raise RuntimeError("partial output was not retained")
  >         print("SIGTERM preserved and partial output retained")
  >     finally:
  >         if process.poll() is None:
  >             process.kill()
  >             process.wait()
  >         server.shutdown()
  >         thread.join()
  > PY
  SIGTERM preserved and partial output retained
