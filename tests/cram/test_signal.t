Check that SIGTERM terminates uclient-fetch both before the event loop runs
(here while the request body is read from a FIFO) and during the transfer:

  $ [ -n "$BUILD_BIN_DIR" ] && export PATH="$BUILD_BIN_DIR:$PATH"
  $ mkfifo body
  $ python3 - <<'PY'
  > import http.server
  > import os
  > from pathlib import Path
  > import signal
  > import subprocess
  > import threading
  > import time
  > class Handler(http.server.BaseHTTPRequestHandler):
  >     def do_POST(self):
  >         self.send_response(200)
  >         self.send_header("Content-Length", "0")
  >         self.end_headers()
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
  > fifo = []
  > def reading_body():
  >     try:
  >         fifo.append(os.open("body", os.O_WRONLY | os.O_NONBLOCK))
  >     except OSError:
  >         return False
  >     return True
  > def receiving():
  >     return output.exists() and output.stat().st_size >= 4096
  > def interrupt(ready, *args):
  >     process = subprocess.Popen(["uclient-fetch", "--proxy=off", "-q", "-O", str(output), *args])
  >     try:
  >         for _ in range(100):
  >             if ready():
  >                 break
  >             if process.poll() is not None:
  >                 raise RuntimeError(f"uclient-fetch exited early: {process.returncode}")
  >             time.sleep(0.05)
  >         else:
  >             raise RuntimeError(f"timed out waiting for {ready.__name__}")
  >         process.send_signal(signal.SIGTERM)
  >         print(f"{ready.__name__}: {process.wait(timeout=5)}")
  >     finally:
  >         if process.poll() is None:
  >             process.kill()
  >             process.wait()
  > with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
  >     threading.Thread(target=server.serve_forever, daemon=True).start()
  >     url = f"http://127.0.0.1:{server.server_port}/"
  >     interrupt(reading_body, "--post-file=body", url)
  >     interrupt(receiving, url)
  >     server.shutdown()
  > print("partial output:", 0 < output.stat().st_size < 1048576)
  > PY
  reading_body: -15
  receiving: -15
  partial output: True
