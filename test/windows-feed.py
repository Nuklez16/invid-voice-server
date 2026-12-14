"""Loopback-only signed package rehearsal. No credentials or signing keys."""
import json
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
feed = event["inputs"]["signed_fixture"].encode("utf-8")
package = Path(sys.argv[1])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/voice-server/latest.json":
            data, marker = feed, "legacy"
        elif path == "/voice-server/1.0.0/invid-voice-server-1.0.0-win-x64.zip":
            data = bytearray(package.read_bytes())
            marker = "valid"
            if not Path("retry").exists():
                data[10] ^= 1
                marker = "corrupt"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        Path(marker).touch()


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("server.pem", "server.key")
with ThreadingHTTPServer(("127.0.0.1", 443), Handler) as server:
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    Path("ready").touch()
    server.serve_forever()
