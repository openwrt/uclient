#!/usr/bin/env python3
#
# HTTP server for the Digest authentication tests.
#
# usage: digest_server.py <port file>
#
# Listens on a free port on 127.0.0.1 and writes its number to <port file>.
#
#   /<name>  redirect to a URL with credentials, together with the Digest
#            challenge <name> from the list below
#   /auth    return the realm from the Authorization header of the request
#
import http.server
import os
import re
import sys

CHALLENGES = {
    "/plain": r'Digest realm="test", qop="auth", nonce="abc"',
    "/escaped-quote": r'Digest realm="te\"st", qop="auth", nonce="abc"',
    "/realm-backslash": 'Digest qop="auth", nonce="abc", realm="aaaaaaaaaaaaaaaa\\',
    "/nonce-backslash": 'Digest realm="test", qop="auth", nonce="aaaaaaaaaaaaaaaa\\',
}


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, status, headers=(), body=b""):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in CHALLENGES:
            location = "http://user:pass@127.0.0.1:%d/auth" % self.server.server_port
            self.reply(302, [("Location", location),
                             ("WWW-Authenticate", CHALLENGES[self.path])])
        elif self.path == "/auth":
            auth = self.headers.get("Authorization", "")
            realm = re.search(r'realm="(?:\\.|[^"\\])*"', auth)
            self.reply(200, body=(realm.group(0) if realm else "none").encode() + b"\n")
        else:
            self.reply(404)


server = http.server.HTTPServer(("127.0.0.1", 0), Handler)

with open(sys.argv[1] + ".tmp", "w") as f:
    f.write("%d\n" % server.server_port)
os.rename(sys.argv[1] + ".tmp", sys.argv[1])

server.serve_forever()
