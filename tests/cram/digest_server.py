#!/usr/bin/env python3
#
# HTTP server for the authentication tests.
#
# usage: digest_server.py <port file>
#
# Listens on a free port on 127.0.0.1 and writes its number to <port file>.
#
#   /<name>          redirect to a URL with credentials, together with the
#                    challenge <name> from the list below
#   /control-chars   the same with a line break in the user name
#   /401/<name>      request authentication with the challenge <name>
#   /401-and-close   stop listening and request authentication, the client can
#                    not connect again
#   /auth            return the credentials (Basic) or the realm (Digest) from
#                    the Authorization header of the request
#
import http.server
import os
import re
import signal
import sys

CHALLENGES = {
    "/basic": 'Basic realm="test"',
    "/plain": r'Digest realm="test", qop="auth", nonce="abc"',
    "/control-chars": 'Digest realm="test", qop="auth", nonce="abc"',
    "/no-qop": 'Digest realm="test", nonce="abc"',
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
            user = "us%0d%0aer" if self.path == "/control-chars" else "user"
            location = "http://%s:pass@127.0.0.1:%d/auth" % (user, self.server.server_port)
            self.reply(302, [("Location", location),
                             ("WWW-Authenticate", CHALLENGES[self.path])])
        elif self.path == "/401-and-close":
            self.server.server_close()
            self.server.closed = True
            self.reply(401, [("WWW-Authenticate", CHALLENGES["/basic"])])
        elif self.path.startswith("/401/") and "Authorization" not in self.headers:
            self.reply(401, [("WWW-Authenticate", CHALLENGES[self.path[4:]])])
        elif self.path == "/auth" or self.path.startswith("/401/"):
            auth = self.headers.get("Authorization", "none")
            realm = re.search(r'realm="(?:\\.|[^"\\])*"', auth)
            self.reply(200, body=(realm.group(0) if realm else auth).encode() + b"\n")
        else:
            self.reply(404)


server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
server.closed = False

with open(sys.argv[1] + ".tmp", "w") as f:
    f.write("%d\n" % server.server_port)
os.rename(sys.argv[1] + ".tmp", sys.argv[1])

while not server.closed:
    server.handle_request()

# wait for the test to stop the server
signal.pause()
