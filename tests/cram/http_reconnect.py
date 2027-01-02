#!/usr/bin/env python3
import socket
import subprocess
import sys
import threading

OK = b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello'
CHUNKED = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'

# name: (first response, whether the server then closes, second response)
CASES = {
    'kept open': (OK, False, OK),
    'kept open, chunked': (CHUNKED + b'5\r\nhello\r\n0\r\n\r\n', False, OK),
    'kept open, empty line before the response': (OK, False, b'\r\n' + OK),
    'kept open, chunked with a trailer': (
        CHUNKED + b'5\r\nhello\r\n0\r\nA: b\r\n\r\n', False, OK),
    'closed instead of a second response': (
        CHUNKED + b'5\r\nhello\r\n0\r\n\r\n', False, b''),
    'closed after a complete response': (OK, True, OK),
    'closed inside a chunk': (CHUNKED + b'a\r\nhello', True, OK),
    'closed after a chunk': (CHUNKED + b'5\r\nhello\r\n', True, OK),
}


def answer(conn, response):
    request = b''
    while b'\r\n\r\n' not in request:
        data = conn.recv(4096)
        if not data:
            return
        request += data
    conn.sendall(response)


def serve(server, response, close, second, connections):
    conn, _ = server.accept()
    connections.append(conn)
    with conn:
        answer(conn, response)
        if not close:
            answer(conn, second)
            return
    conn, _ = server.accept()
    connections.append(conn)
    with conn:
        answer(conn, second)


for name, (response, close, second) in CASES.items():
    with socket.create_server(('127.0.0.1', 0)) as server:
        connections = []
        thread = threading.Thread(
            target=serve, args=(server, response, close, second, connections), daemon=True)
        thread.start()
        result = subprocess.run(
            [*sys.argv[1:], f'http://127.0.0.1:{server.getsockname()[1]}/'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
        print(f'{name}:\n{result.stdout}connections: {len(connections)}')
        if result.returncode:
            print(f'exit {result.returncode}')
