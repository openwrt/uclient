#!/usr/bin/env python3
import socket
import subprocess
import sys
import threading
import time

HEAD = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
CHUNK = HEAD + b'5\r\nhello'
DONE = b'Download completed (5 bytes)'
BIG = b'x' * 40000
CUT = b'Connection reset prematurely'
STALL = b'Connection error: Connection timed out'

# name: (parts of the response, exit code, body, end of stderr)
CASES = {
    'complete': ([CHUNK + b'\r\n0\r\n\r\n'], 0, b'hello', DONE),
    'complete, with a trailer': (
        [HEAD + b'%x\r\n' % len(BIG) + BIG + b'\r\n0\r\nDigest: abcdefghijkl\r\n\r\n'],
        0, BIG, b'Download completed (40000 bytes)'),
    'cut inside a chunk': ([HEAD + b'a\r\nhello'], 4, b'hello', CUT),
    'cut after the data of a chunk': ([CHUNK], 4, b'hello', CUT),
    'cut before the first chunk': ([HEAD], 4, b'', CUT),
    'cut after a chunk': ([CHUNK + b'\r\n'], 4, b'hello', CUT),
    'cut after a chunk, CRLF sent later': ([CHUNK, b'\r\n'], 4, b'hello', CUT),
    'cut inside a chunk size': ([CHUNK + b'\r\n5'], 4, b'hello', CUT),
    'cut inside a chunk size sent later': ([CHUNK + b'\r\n', b'5'], 4, b'hello', CUT),
    'stall after a chunk, CRLF sent later': ([CHUNK, b'\r\n', None], 4, b'hello', STALL),
}


def serve(server, parts):
    conn, _ = server.accept()
    with conn:
        request = b''
        while b'\r\n\r\n' not in request:
            data = conn.recv(4096)
            if not data:
                break
            request += data
        for i, part in enumerate(parts):
            if i:
                time.sleep(0.5)
            if part is None:    # keep the connection open until the client gives up
                conn.recv(1)
            else:
                conn.sendall(part)


for name, (parts, code, body, message) in CASES.items():
    with socket.create_server(('127.0.0.1', 0)) as server:
        thread = threading.Thread(target=serve, args=(server, parts), daemon=True)
        thread.start()
        try:
            result = subprocess.run(
                [*sys.argv[1:], '--no-proxy', '-T', '5', '-O', '-',
                 f'http://127.0.0.1:{server.getsockname()[1]}/'],
                capture_output=True, timeout=15)
        except subprocess.TimeoutExpired:
            print(f'{name}: still running after 15 seconds')
            continue
        thread.join(5)
    # A timeout also exits 4.
    if ((result.returncode, result.stdout) == (code, body) and
            result.stderr.rstrip().endswith(message)):
        print(f'{name}: OK')
    else:
        print(f'{name}: exit {result.returncode}, body {result.stdout!r}')
        print(f'stderr: {result.stderr!r}')
