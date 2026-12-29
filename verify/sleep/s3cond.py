#!/usr/bin/env python3
"""s3cond.py LISTEN_PORT UPSTREAM_PORT ROOT

The object store's `If-Match` on DELETE, which GlideFS asks for at startup and versitygw ignores (GlideFS's own tests put the
same clause in front of MinIO). Every write of a key holds that key's lock, so a conditional DELETE and a PUT cannot both win.
ROOT is versitygw's posix directory, where an object's ETag is the `user.etag` attribute of its file. Requests go through as
they came: their signature covers their own Host, which is kept.
"""
import collections
import http.client
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

PORT, UPSTREAM, ROOT = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
LOCKS = collections.defaultdict(threading.Lock)
TABLE = threading.Lock()


def refusal(key):
    """What a DELETE with `If-Match` answers when it may not go through: nothing when it may."""
    def answer(status, code):
        return status, f"<Error><Code>{code}</Code><Message>{code}</Message></Error>".encode()

    try:
        etag = os.getxattr(os.path.join(ROOT, key), "user.etag").decode()
    except FileNotFoundError:
        return lambda wanted: answer(404, "NoSuchKey")
    return lambda wanted: None if wanted.strip('"') == etag.strip('"') else answer(412, "PreconditionFailed")


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 5  # seconds an idle connection is kept, as a store closes its own: GlideFS's are counted

    def log_message(self, *_):
        pass  # versitygw writes the access log

    def reply(self, status, headers, body):
        self.send_response_only(status)
        for name, value in headers:
            if name.lower() not in ("content-length", "transfer-encoding", "connection"):
                self.send_header(name, value)
        length = dict((n.lower(), v) for n, v in headers).get("content-length")
        self.send_header("Content-Length", length if self.command == "HEAD" and length else str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def forward(self, body):
        up = http.client.HTTPConnection("127.0.0.1", UPSTREAM, timeout=300)
        try:
            up.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
            for name, value in self.headers.items():
                if name.lower() != "expect":
                    up.putheader(name, value)
            up.endheaders(body)
            r = up.getresponse()
            self.reply(r.status, r.getheaders(), r.read())
        finally:
            up.close()

    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.command not in ("PUT", "DELETE", "POST"):
            return self.forward(body)
        key = unquote(urlsplit(self.path).path).lstrip("/")
        with TABLE:
            lock = LOCKS[key]
        with lock:
            wanted = self.headers.get("If-Match") if self.command == "DELETE" else None
            refused = wanted and refusal(key)(wanted)
            if refused:
                return self.reply(refused[0], [("Content-Type", "application/xml")], refused[1])
            self.forward(body)

    do_GET = do_HEAD = do_PUT = do_DELETE = do_POST = handle_any


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 1024


Server(("127.0.0.1", PORT), Proxy).serve_forever()
