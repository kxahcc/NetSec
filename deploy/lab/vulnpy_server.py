#!/usr/bin/env python3
"""Intentionally vulnerable mini web app for non-DVWA regression (stdlib only).

Endpoints:
  /            index
  /items?id=   SQLi (error/boolean based)
  /search?q=   reflected XSS
  /read?file=  LFI
  /redirect?url=  open redirect
  /login       default-credential form (admin/password)
"""
import html
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ITEMS = {
    "1": ("alpha", 10),
    "2": ("beta", 20),
    "3": ("gamma", 30),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "VulnPy/1.0")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        query = parse_qs(urlparse(self.path).query)
        if path == "/":
            self._send(200, "<html><body><h1>VulnPy</h1><ul>"
                            "<li><a href='/items?id=1'>items?id=1</a></li>"
                            "<li><a href='/search?q=hello'>search?q=hello</a></li>"
                            "<li><a href='/read?file=README.md'>read?file=README.md</a></li>"
                            "<li><a href='/redirect?url=https://example.com'>redirect</a></li>"
                            "<li><a href='/login'>login</a></li></ul></body></html>")
            return
        if path == "/items":
            ident = (query.get("id") or [""])[0]
            if re.search(r"['\"\\s;]", ident):
                self._send(500, "SQLite error: near &quot;%s&quot;: syntax error" % html.escape(ident))
            elif ident in ITEMS:
                name, price = ITEMS[ident]
                self._send(200, "<html><body>Item: %s (id=%s) price=%s</body></html>" % (html.escape(name), html.escape(ident), price))
            else:
                self._send(200, "<html><body>no item with id=%s</body></html>" % html.escape(ident))
            return
        if path == "/search":
            q = (query.get("q") or [""])[0]
            self._send(200, "<html><body><p>Results for: " + q + "</p></body></html>")
            return
        if path == "/read":
            name = (query.get("file") or [""])[0]
            try:
                with open(name, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read(4000)
            except Exception as exc:
                content = "read error: %s" % exc
            self._send(200, "<html><body><pre>%s</pre></body></html>" % html.escape(content))
            return
        if path == "/redirect":
            target = (query.get("url") or [""])[0] or "/"
            self._send(302, "", extra={"Location": target})
            return
        if path == "/login":
            self._send(200, "<html><body><h1>Login</h1><form method='post' action='/login'>"
                            "<input name='username'><input name='password' type='password'>"
                            "<button>Login</button></form></body></html>")
            return
        self._send(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        if urlparse(self.path).path == "/login":
            fields = dict(parse_qs(raw))
            user = (fields.get("username") or [""])[0]
            pwd = (fields.get("password") or [""])[0]
            if user == "admin" and pwd == "password":
                self._send(200, "<html><body>Welcome admin</body></html>")
            else:
                self._send(401, "<html><body>login failed</body></html>")
            return
        self._send(404, "not found")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8800), Handler).serve_forever()