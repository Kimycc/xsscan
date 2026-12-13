#!/usr/bin/env python3
"""Lab rentan lokal untuk menguji xsscan. JANGAN di-deploy di internet.

Sengaja berisi 4 kasus:
  /            -> komentar tersimpan, dirender mentah (stored XSS)
  /search?q=   -> refleksi mentah di teks HTML (reflected XSS)
  /profile?name= -> refleksi mentah di dalam value="..." (attribute breakout)
  /dom         -> inline JS: location.hash -> innerHTML (DOM-based)
  /safe?q=     -> kontrol negatif, semua di-escape (tidak boleh dilaporkan)
  /header      -> nilai header Referer dirender mentah (XSS via header)
  /spa         -> pola React dangerouslySetInnerHTML dari location.search
  /auth        -> komentar tersimpan, hanya untuk yang punya cookie lab_session=1
  /private     -> ada di robots.txt (Disallow) — scanner harus melewatinya

Pakai: python3 lab/vuln_lab.py [port]
"""

import html
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

COMMENTS: list[str] = []
AUTH_COMMENTS: list[str] = []
AUTH_COOKIE = "lab_session=1"
PAGE = """<!doctype html>
<html lang="id"><head><meta charset="utf-8"><title>Lab Rentan</title>
<style>body{{font-family:system-ui;max-width:40rem;margin:2rem auto}}</style></head>
<body>
<h1>Lab Rentan XSS</h1>
<form method="get" action="/search"><input name="q" value=""><button>Cari</button></form>
<form method="post" action="/comment">
  <textarea name="comment" rows="3" cols="40"></textarea><button>Kirim</button>
</form>
<ul>
  <li><a href="/search?q=halo">/search</a></li>
  <li><a href="/profile?name=budi">/profile</a></li>
  <li><a href="/safe?q=halo">/safe (aman)</a></li>
  <li><a href="/dom">/dom</a></li>
  <li><a href="/header">/header</a></li>
  <li><a href="/spa">/spa</a></li>
  <li><a href="/auth">/auth (butuh cookie)</a></li>
  <li><a href="/private">/private (dilarang robots.txt)</a></li>
</ul>
<h2>Komentar</h2>
<div id="comments">{comments}</div>
</body></html>
"""

AUTH_PAGE = """<!doctype html>
<html lang="id"><head><meta charset="utf-8"><title>Area Login</title></head>
<body>
<h1>Area login (cookie lab_session=1)</h1>
<form method="post" action="/auth-comment">
  <textarea name="comment" rows="3" cols="40"></textarea><button>Kirim</button>
</form>
<div id="auth-comments">{comments}</div>
</body></html>
"""


def _has_auth(handler) -> bool:
    return AUTH_COOKIE in (handler.headers.get("Cookie") or "")


class Handler(BaseHTTPRequestHandler):
    server_version = "VulnLab/1.0"

    def log_message(self, fmt, *args):  # senyap
        pass

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8"):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parts.query)

        if parts.path == "/":
            rendered = "".join(f"<p>{c}</p>" for c in COMMENTS)
            self._send(200, PAGE.format(comments=rendered))

        elif parts.path == "/search":
            q = query.get("q", [""])[0]
            self._send(200, f"<html><body><p>Hasil untuk: {q}</p></body></html>")

        elif parts.path == "/profile":
            name = query.get("name", [""])[0]
            self._send(200, f'<html><body><input name="n" value="{name}"></body></html>')

        elif parts.path == "/safe":
            q = html.escape(query.get("q", [""])[0])
            self._send(200, f"<html><body><p>Hasil untuk: {q}</p></body></html>")

        elif parts.path == "/dom":
            self._send(
                200,
                """<html><body><div id="out"></div><script>
                const frag = decodeURIComponent(location.hash.slice(1));
                document.getElementById("out").innerHTML = frag;
                </script></body></html>""",
            )

        elif parts.path == "/header":
            referer = self.headers.get("Referer", "")
            self._send(200, f"<html><body><p>Referer kamu: {referer}</p></body></html>")

        elif parts.path == "/spa":
            self._send(
                200,
                """<html><body><div id="root"></div><script>
                const params = new URLSearchParams(location.search);
                const html = params.get('q');
                ReactDOM.render(React.createElement('div', {dangerouslySetInnerHTML: {__html: html}}), document.getElementById('root'));
                </script></body></html>""",
            )

        elif parts.path == "/auth":
            if not _has_auth(self):
                self.send_response(302)
                self.send_header("Location", "/")
                self.end_headers()
                return
            rendered = "".join(f"<p>{c}</p>" for c in AUTH_COMMENTS)
            self._send(200, AUTH_PAGE.format(comments=rendered))

        elif parts.path == "/comment":
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers()

        elif parts.path == "/private":
            q = query.get("q", [""])[0]
            self._send(200, f"<html><body><p>privat: {q}</p></body></html>")

        elif parts.path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /private\n", "text/plain")

        else:
            self._send(404, "<html><body>404</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        form = urllib.parse.parse_qs(body)

        if self.path == "/comment":
            text = form.get("comment", [""])[0]
            COMMENTS.append(text)
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers()
        elif self.path == "/auth-comment" and _has_auth(self):
            AUTH_COMMENTS.append(form.get("comment", [""])[0])
            self.send_response(302)
            self.send_header("Location", "/auth")
            self.end_headers()
        else:
            self._send(404, "<html><body>404</body></html>")


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Lab rentan (lokal saja) di http://127.0.0.1:{port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
