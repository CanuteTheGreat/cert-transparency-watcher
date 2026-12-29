#!/usr/bin/env python3
"""Fixtures for ci/conformance.py (docs/CLI-STANDARD.md E8): prints one JSON line with the cases, then waits for stdin to close.
Localhost only: a fake crt.sh on 127.0.0.1 (--crtsh-url) serves one recent certificate for example.test; the
unreachable case points --certspotter-url at a port that is closed again at once (no real CT service is contacted)."""
import datetime
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import socketserver


class ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):  # http.server.ThreadingHTTPServer is 3.7+; this tool runs on 3.6
    daemon_threads = True

ODD = "C=XX, O=Unexpected CA Ltd, CN=Odd Issuing CA"
NOW = (datetime.datetime.utcnow() - datetime.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S")
CERTS = [{"issuer_ca_id": 1, "issuer_name": ODD, "common_name": "www.example.test", "name_value": "example.test\nwww.example.test",
          "id": 1, "not_before": NOW, "not_after": NOW, "serial_number": "%032x" % 1, "result_count": 2}]


class CrtSh(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        data = json.dumps(CERTS).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


srv = ThreadingHTTPServer(("127.0.0.1", 0), CrtSh)
threading.Thread(target=srv.serve_forever, daemon=True).start()
crtsh = "http://127.0.0.1:%d/?q={}&output=json" % srv.server_address[1]
s = socket.socket()
s.bind(("127.0.0.1", 0))
closed = "http://127.0.0.1:%d/issuances" % s.getsockname()[1]
s.close()
cases = {
    # no allow list: certificates are listed, nothing is flagged
    "clean": {"args": ["example.test", "--crtsh-url", crtsh]},
    # the certificate's issuer is not on the allow list: flagged (high)
    "findings": {"args": ["example.test", "--allow-issuer", "Let's Encrypt", "--crtsh-url", crtsh]},
    "bad_input": {"args": ["example.test", "--fail-on-new", "--crtsh-url", crtsh]},  # --fail-on-new needs --state
    "unreachable": {"args": ["example.test", "--source", "certspotter", "--certspotter-url", closed]},
}
print(json.dumps({"cases": cases, "env": {}}), flush=True)
sys.stdin.read()
srv.shutdown()
srv.server_close()
