#!/usr/bin/env python3
import socket
import subprocess
import sys
import threading

UNAUTHORIZED = (b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="test"\r\n'
                b'Connection: close\r\nContent-Length: 0\r\n\r\n')
OK = b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello'


def answer(conn, response):
    request = b''
    while b'\r\n\r\n' not in request:
        data = conn.recv(4096)
        if not data:
            return
        request += data
    conn.sendall(response)


def serve(server, refuse):
    conn, _ = server.accept()
    with conn:
        if refuse:
            server.close()
        answer(conn, UNAUTHORIZED)
    if refuse:
        return
    conn, _ = server.accept()
    with conn:
        answer(conn, OK)


for name, refuse in {'retry accepted': False, 'retry refused': True}.items():
    with socket.create_server(('127.0.0.1', 0)) as server:
        port = server.getsockname()[1]
        threading.Thread(target=serve, args=(server, refuse), daemon=True).start()
        result = subprocess.run(
            [*sys.argv[1:], '--no-proxy', '-q', '-O', '-', f'http://user:password@127.0.0.1:{port}/'],
            stdout=subprocess.PIPE, text=True, timeout=30)
        print(f'{name}: exit {result.returncode}, body {result.stdout!r}')
