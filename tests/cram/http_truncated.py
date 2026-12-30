#!/usr/bin/env python3
import socket
import subprocess
import sys
import threading

HEAD = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
CASES = {
    'complete': (HEAD + b'5\r\nhello\r\n0\r\n\r\n', 0, b'hello'),
    'cut inside a chunk': (HEAD + b'a\r\nhello', 4, b'hello'),
    'cut after the data of a chunk': (HEAD + b'5\r\nhello', 4, b'hello'),
    'cut before the first chunk': (HEAD, 4, b''),
}


def serve(server, response):
    conn, _ = server.accept()
    with conn:
        request = b''
        while b'\r\n\r\n' not in request:
            data = conn.recv(4096)
            if not data:
                break
            request += data
        conn.sendall(response)


for name, (response, code, body) in CASES.items():
    with socket.create_server(('127.0.0.1', 0)) as server:
        thread = threading.Thread(target=serve, args=(server, response), daemon=True)
        thread.start()
        result = subprocess.run(
            [*sys.argv[1:], '--no-proxy', '-T', '5', '-O', '-',
             f'http://127.0.0.1:{server.getsockname()[1]}/'],
            capture_output=True, timeout=15)
        thread.join(5)
    # A timeout also exits 4.
    if ((result.returncode, result.stdout) == (code, body) and
            (code == 0 or b'Connection reset prematurely' in result.stderr.splitlines())):
        print(f'{name}: OK')
    else:
        print(f'{name}: exit {result.returncode}, body {result.stdout!r}')
        print(f'stderr: {result.stderr!r}')
