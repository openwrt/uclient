#!/usr/bin/env python3
import http.server
import subprocess
import sys
import threading


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        chunks = {
            '/valid': b'3\r\nOK\n\r\n0\r\n\r\n',
            '/invalid': b'invalid\r\n',
            '/negative': b'-1\r\n',
            '/overflow': b'FFFFFFFFFFFFFFFFFFFFFFFF\r\n',
        }
        self.connection.sendall(
            b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n' +
            chunks[self.path])

    def log_message(self, *args):
        pass


with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for path in ('/valid', '/invalid', '/negative', '/overflow'):
            result = subprocess.run(
                [*sys.argv[1:], '-q', '--no-proxy', '-T', '2', '-O', '-',
                 f'http://127.0.0.1:{server.server_port}{path}'],
                capture_output=True, timeout=5)
            expected = (0, b'OK\n') if path == '/valid' else (7, b'')
            if (result.returncode, result.stdout) != expected:
                raise SystemExit(f'{path}: exit {result.returncode}, '
                                 f'body {result.stdout!r}, error {result.stderr!r}')
            print(f'{path}: OK')
    finally:
        server.shutdown()
        thread.join()
