#!/usr/bin/env python3
"""Raw OTLP/HTTP capture: appends each POST /v1/traces body (gunzipped) to <out>
as [4-byte big-endian length][body]. Discards logs and metrics. 127.0.0.1 only."""
import gzip, struct, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OUT, PORT = sys.argv[1], int(sys.argv[2])
lock = threading.Lock()


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        if self.path == "/v1/traces":
            with lock, open(OUT, "ab") as f:
                f.write(struct.pack(">I", len(body)) + body)
        self.send_response(200)
        self.send_header("Content-Type", "application/x-protobuf")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
