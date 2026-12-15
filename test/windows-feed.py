"""Loopback-only signed package rehearsal. No credentials or signing keys."""
import json
import os
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

package = Path(sys.argv[1])
if len(sys.argv) == 2:
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    feed = event["inputs"]["signed_fixture"].encode("utf-8")
    feed_name = "latest.json"
else:
    feed = Path(sys.argv[2]).read_bytes()
    feed_name = "stable-v1.json"
version = json.loads(json.loads(feed)["signed"])["version"]


class Handler(BaseHTTPRequestHandler):
    # Keep the TLS connection open while the packaged Node drains the archive.
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == f"/voice-server/{feed_name}":
            data, marker = feed, "requested-feed"
        elif path == f"/voice-server/{version}/{package.name}":
            data = bytearray(package.read_bytes())
            marker = "valid"
            if not Path("retry").exists():
                data[10] ^= 1
                marker = "corrupt"
        else:
            self.send_error(404)
            return
        Path(marker).touch()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if marker == "requested-feed":
            self.wfile.write(data)
        else:
            chunk_size = 64 * 1024
            for start in range(0, len(data), chunk_size):
                self.wfile.write(data[start:start + chunk_size])
                time.sleep(0.001)


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("server.pem", "server.key")
with ThreadingHTTPServer(("127.0.0.1", 443), Handler) as server:
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    Path("ready").touch()
    server.serve_forever()
