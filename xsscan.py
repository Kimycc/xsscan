#!/usr/bin/env python3
"""xsscan — scanner XSS untuk sistem MILIK SENDIRI / yang kamu berwenang menguji.

Deteksi:
  * reflected pada query string (GET)
  * reflected pada form (GET & POST)
  * refleksi nilai header: Referer, User-Agent, X-Forwarded-For, X-Forwarded-Host, Origin
  * breakout konteks: teks HTML, atribut ber-quote / tanpa quote, blok <script>, komentar
  * stored candidate: submit probe lalu GET ulang halaman (perlu verifikasi manual)
  * indikasi DOM-based XSS dari analisis statis JS (source + sink di satu script),
    termasuk innerHTML/eval/jQuery/React dangerouslySetInnerHTML/Vue v-html/srcdoc

Sifat: non-destruktif. Payload hanya penanda teks + karakter pembatas, tidak mengeksekusi
JS, tidak mencuri cookie, tidak mengubah data selain satu probe pada form (bisa dimatikan
dengan --no-stored).

Pakai:
    xsscan -d domain.com --authorized
    xsscan -d 127.0.0.1:8099 --authorized --json laporan.json
    xsscan -d https://situskamu.com --authorized --no-stored --max-pages 10
    xsscan -d domain.com --authorized --cookie 'session=abc'      # area setelah login
    xsscan -d domain.com --authorized --cookie-file ~/.xs-cookie  # cookie dari file (aman)
    XSSCAN_COOKIE='session=abc' xsscan -d domain.com --authorized # via environment
    xsscan -d domain.com --authorized --header 'X-Key: nilai'      # header tambahan

Hanya jalankan pada aset yang kamu miliki atau punya izin tertulis.
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import random
import re
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from urllib import robotparser

VERSION = "1.2.0"
DEFAULT_UA = f"xsscan/{VERSION} (authorised self-assessment)"
TAIL = "\"'<>"  # karakter pembatas: kalau lolos mentah, konteks bisa di-break
SKIP_INPUT_TYPES = {"submit", "button", "image", "file", "password", "reset"}

SOURCES = [
    ("location.search/hash/href", r"location\.(?:search|hash|href)"),
    ("document.URL/referrer", r"document\.(?:URL|documentURI|referrer)"),
    ("window.name", r"window\.name"),
    ("document.cookie", r"document\.cookie"),
    ("localStorage/sessionStorage", r"(?:local|session)Storage"),
    ("event.data (postMessage)", r"\b(?:event|e|evt)\.data\b"),
    ("URLSearchParams", r"new\s+URLSearchParams\s*\("),
]
SINKS = [
    ("innerHTML/outerHTML", r"\.(?:inner|outer)HTML\s*\+?="),
    ("document.write", r"document\.write(?:ln)?\s*\("),
    ("eval", r"\beval\s*\("),
    ("new Function", r"\bnew\s+Function\s*\("),
    ("insertAdjacentHTML", r"insertAdjacentHTML\s*\("),
    ("setTimeout/setInterval(string)", r"set(?:Timeout|Interval)\s*\(\s*[\"']"),
    ("jQuery .html/.append", r"\$\([^)]*\)\.(?:html|append|prepend|replaceWith)\s*\("),
    ("React dangerouslySetInnerHTML", r"dangerouslySetInnerHTML"),
    ("Vue v-html", r"v-html\s*="),
    ("iframe srcdoc", r"\.srcdoc\s*="),
    ("javascript: URL", r"\.(?:href|src|action)\s*=\s*[^;]{0,60}?javascript:"),
    ("createContextualFragment", r"createContextualFragment\s*\("),
    ("setAttribute(on*/srcdoc/href)", r"setAttribute\s*\(\s*[\"'](?:on\w+|srcdoc|href|src)[\"']"),
]

# Kalau nilai yang masuk sink sudah lewat salah satu ini, temuan diturunkan ke LOW.
# Bukan jaminan aman (harus dicek manual), tapi mencegah false positive yang berisik.
SANITIZERS = [
    r"escapeHtml\s*\(",
    r"escapeHTML\s*\(",
    r"htmlEscape\s*\(",
    r"sanitize\w*\s*\(",
    r"DOMPurify\s*\.\s*sanitize\s*\(",
    r"encodeURIComponent\s*\(",
    r"\.textContent\s*=",
    r"\.innerText\s*=",
    r"createTextNode\s*\(",
]


# ----------------------------------------------------------------------------- util


class C:
    """ANSI warna, otomatis mati kalau output bukan terminal."""

    on = sys.stdout.isatty()

    @classmethod
    def _w(cls, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if cls.on else text

    @classmethod
    def high(cls, t: str) -> str:
        return cls._w("1;31", t)

    @classmethod
    def med(cls, t: str) -> str:
        return cls._w("1;33", t)

    @classmethod
    def low(cls, t: str) -> str:
        return cls._w("2", t)

    @classmethod
    def ok(cls, t: str) -> str:
        return cls._w("1;32", t)

    @classmethod
    def dim(cls, t: str) -> str:
        return cls._w("2", t)


def rand_token(n: int = 6) -> str:
    return "xs" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def same_host(a: str, b: str) -> bool:
    return urllib.parse.urlsplit(a).netloc.lower() == urllib.parse.urlsplit(b).netloc.lower()


def snippet(body: str, idx: int, width: int = 70) -> str:
    start = max(0, idx - width // 2)
    raw = body[start : idx + width]
    return re.sub(r"\s+", " ", raw).strip()


# ---------------------------------------------------------------------------- HTTP


class Budget(Exception):
    pass


class Fetcher:
    def __init__(
        self,
        delay: float,
        timeout: float,
        max_requests: int,
        headers: dict[str, str] | None = None,
        cookie: str = "",
    ):
        self.delay = delay
        self.timeout = timeout
        self.max_requests = max_requests
        self.headers = headers or {}
        self.cookie = cookie
        self.count = 0
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def request(
        self,
        url: str,
        data: dict[str, str] | None = None,
        method: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ):
        if self.count >= self.max_requests:
            raise Budget(f"batas {self.max_requests} request tercapai")
        if self.delay > 0:
            time.sleep(self.delay)
        self.count += 1

        body_bytes = urllib.parse.urlencode(data, doseq=True).encode() if data is not None else None
        req = urllib.request.Request(url, data=body_bytes, method=method)
        req.add_header("User-Agent", DEFAULT_UA)
        req.add_header("Accept", "text/html,application/xhtml+xml")
        if body_bytes is not None:
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
        if self.cookie:
            req.add_header("Cookie", self.cookie)
        for key, value in self.headers.items():
            req.add_header(key, value)
        for key, value in (extra_headers or {}).items():
            req.add_header(key, value)

        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(1_000_000)
                charset = resp.headers.get_content_charset() or "utf-8"
                return resp.status, resp.geturl(), dict(resp.headers), raw.decode(charset, "replace")
        except urllib.error.HTTPError as exc:
            raw = exc.read(500_000) if hasattr(exc, "read") else b""
            charset = exc.headers.get_content_charset() if exc.headers else None
            return exc.code, url, dict(exc.headers or {}), raw.decode(charset or "utf-8", "replace")
        except Exception:  # noqa: BLE001 - koneksi gagal bukan alasan crash
            return 0, url, {}, ""


# ------------------------------------------------------------------------ ekstraksi


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.scripts: list[dict] = []  # {"code": str, "line": int baris awal di HTML}
        self._form: dict | None = None
        self._in_script = False
        self._buf: list[str] = []
        self._script_line = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {
                "action": a.get("action") or "",
                "method": (a.get("method") or "get").lower(),
                "inputs": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "textarea") and self._form is not None:
            self._form["inputs"].append(
                {
                    "name": a.get("name") or "",
                    "type": (a.get("type") or "text").lower(),
                    "value": a.get("value") or "",
                }
            )
        elif tag == "script":
            self._in_script = True
            self._buf = []
            self._script_line = self.getpos()[0]

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script:
            self._in_script = False
            self.scripts.append({"code": "".join(self._buf), "line": max(1, self._script_line)})
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._in_script:
            if not self._buf:
                self._script_line = self.getpos()[0]
            self._buf.append(data)


def parse_page(html: str) -> PageParser:
    parser = PageParser()
    try:
        parser.feed(html)
    except Exception:  # noqa: BLE001 - HTML rusak tetap kita analisis semampunya
        pass
    return parser


# ---------------------------------------------------------------------- analisis


@dataclass
class Finding:
    kind: str
    severity: str
    method: str
    url: str
    param: str
    context: str
    detail: str
    evidence: str = ""
    line: str = ""  # lokasi di source: "baris 886 → 921"
    hint: str = ""  # cara cek manual (perintah siap tempel)


def classify(body: str, token: str) -> tuple[str, set[str], int] | None:
    """Tentukan konteks tempat token terpantul + karakter mana yang lolos mentah."""
    idx = body.find(token)
    if idx < 0:
        return None

    before = body[:idx]
    window = body[idx + len(token) : idx + len(token) + len(TAIL) + 8]
    raw = {ch for ch in set(TAIL) if ch in window}

    if before.rfind("<!--") > before.rfind("-->"):
        ctx = "komentar HTML"
    elif before.rfind("<script") > before.rfind("</script>"):
        ctx = "blok <script>"
    elif before.rfind("<") > before.rfind(">"):
        seg = before[before.rfind("<") :]
        dq, sq = seg.rfind('"'), seg.rfind("'")
        if dq > sq and dq >= 0:
            ctx = 'atribut ber-quote "'
        elif sq >= 0:
            ctx = "atribut ber-quote '"
        else:
            ctx = "atribut tanpa quote"
    else:
        ctx = "teks HTML"

    return ctx, raw, idx


def assess(ctx: str, raw: set[str]) -> tuple[str, str] | None:
    """(severity, penjelasan) atau None kalau refleksi aman/ter-encode."""
    if ctx == "komentar HTML":
        return None
    if ctx == "blok <script>":
        if raw & {'"', "'", "<"}:
            return "HIGH", "di dalam JS: quote mentah lolos, string bisa diputus"
        return None
    if ctx.startswith("atribut"):
        if "tanpa quote" in ctx and (raw & {">", "<"}):
            return "HIGH", "atribut tanpa quote: tag baru bisa disisipkan"
        if raw & {'"', "'"}:
            return "HIGH", "quote mentah lolos: atribut bisa ditutup lalu disisipi event handler"
        if raw & {"<"}:
            return "MEDIUM", "'<' mentah di atribut"
        return None
    # teks HTML
    if "<" in raw and ">" in raw:
        return "HIGH", "tag HTML mentah diterima di body"
    if "<" in raw:
        return "MEDIUM", "'<' mentah diterima di body"
    return None


def dom_scan(scripts: list[dict], url: str) -> list[Finding]:
    out: list[Finding] = []
    for item in scripts:
        script = item["code"] if isinstance(item, dict) else item
        start = item.get("line", 1) if isinstance(item, dict) else 1
        if len(script) < 10:
            continue
        src = next(((lbl, m) for lbl, pat in SOURCES if (m := re.search(pat, script))), None)
        sink = next(((lbl, m) for lbl, pat in SINKS if (m := re.search(pat, script))), None)
        if not (src and sink):
            continue

        src_lbl, src_m = src
        sink_lbl, sink_m = sink
        src_at, sink_at = src_m.start(), sink_m.start()
        src_line = start + script[:src_at].count("\n")
        sink_line = start + script[:sink_at].count("\n")

        # sanitizer yang dipakai di antara titik source dan sink -> kemungkinan besar aman
        window = script[src_at : sink_at + 240]
        san = next((p for p in SANITIZERS if re.search(p, window)), None)
        san_name = re.sub(r"\\s\*\\\(.*$", "", san).replace("\\", "") if san else ""

        if san:
            severity = "LOW"
            detail = (
                f"source ({src_lbl}) → sink ({sink_lbl}); "
                f"tapi ada sanitizer '{san_name}(...)' di jalur yang sama — kemungkinan FALSE POSITIVE"
            )
            extra = f"\n        cek   : buka baris {src_line}–{sink_line}, pastikan SEMUA cabang memakai {san_name}()"
        else:
            severity = "MEDIUM"
            detail = f"source ({src_lbl}) + sink ({sink_lbl}) di script yang sama, tanpa sanitizer terlihat"
            extra = f"\n        cek   : buka baris {sink_line} — nilai apa yang masuk, dari mana asalnya (user-controlled?)"

        out.append(
            Finding(
                kind="dom",
                severity=severity,
                method="GET",
                url=url,
                param="-",
                context=f"inline <script> baris {src_line} → {sink_line}",
                detail=detail,
                evidence=snippet(script, sink_at),
                line=f"source: baris {src_line} | sink: baris {sink_line}",
                hint=f"curl -s {url} | sed -n '{src_line},{sink_line}p'{extra}",
            )
        )
    return out


HEADER_TESTS = ["Referer", "User-Agent", "X-Forwarded-For", "X-Forwarded-Host", "Origin"]
SAMPLE_PAGES = 8  # berapa halaman yang ikut diuji refleksi header (5 header x N halaman)


# ------------------------------------------------------------------------- scanner


class Scanner:
    def __init__(self, fetcher: Fetcher, base: str, args) -> None:
        self.f = fetcher
        self.base = base
        self.args = args
        self.findings: list[Finding] = []
        self.seen_findings: set[tuple] = set()
        self.visited: set[str] = set()
        self.tested: set[tuple] = set()
        self.pages = 0
        self.encoded = 0
        self.skipped_robots = 0
        self.sample_pages: list[str] = []
        self.errors: list[str] = []
        self.robots = robotparser.RobotFileParser()
        self._load_robots()

    # -- guardrail -----------------------------------------------------------
    def _load_robots(self) -> None:
        # robots.txt selalu di root host, bukan di path/query target.
        split = urllib.parse.urlsplit(self.base)
        status, _, _, body = self.f.request(f"{split.scheme}://{split.netloc}/robots.txt")
        if status == 200 and body:
            self.robots.parse(body.splitlines())
        else:
            self.robots.parse([])

    def allowed(self, url: str) -> bool:
        if self.robots.can_fetch(DEFAULT_UA, url):
            return True
        self.skipped_robots += 1
        return False

    # -- pencatatan ----------------------------------------------------------
    def add(self, finding: Finding) -> None:
        key = (finding.kind, urllib.parse.urlsplit(finding.url).path, finding.param, finding.severity)
        if key in self.seen_findings:
            return
        self.seen_findings.add(key)
        self.findings.append(finding)

    # -- probe ---------------------------------------------------------------
    def probe(self, url: str, param: str, method: str, page_url: str, form: dict | None = None):
        token = rand_token()
        payload = token + TAIL

        if method == "POST" and form is not None:
            data = {}
            for inp in form["inputs"]:
                name = inp["name"]
                if not name or inp["type"] in SKIP_INPUT_TYPES:
                    continue
                data[name] = payload if name == param else (inp["value"] or "1")
            status, final, _, body = self.f.request(url, data=data, method="POST")
            sent_method = "POST"
        else:
            split = urllib.parse.urlsplit(url)
            query = urllib.parse.parse_qs(split.query, keep_blank_values=True)
            if param not in query:
                return
            query[param] = [payload]
            target = urllib.parse.urlunsplit(split._replace(query=urllib.parse.urlencode(query, doseq=True)))
            status, final, _, body = self.f.request(target)
            sent_method = "GET"

        if status == 0 or not body:
            self.errors.append(f"{sent_method} {url} [{param}] -> status {status}")
            return

        hit = classify(body, token)
        if hit is None:
            return

        ctx, raw, idx = hit
        verdict = assess(ctx, raw)
        if verdict is None:
            self.encoded += 1
            return

        severity, detail = verdict
        self.add(
            Finding(
                kind="reflected",
                severity=severity,
                method=sent_method,
                url=url,
                param=param,
                context=ctx,
                detail=detail,
                evidence=snippet(body, idx),
            )
        )

        if method == "POST" and form is not None and self.args.stored:
            # cek di URL hasil redirect (bukan response POST / action mentah)
            self.check_stored(final, param, token)

    def check_stored(self, action_url: str, param: str, token: str) -> None:
        """GET ulang halaman setelah submit: kalau token masih ada, kemungkinan tersimpan."""
        status, _, _, body = self.f.request(action_url)
        if status == 0 or token not in body:
            return
        idx = body.find(token)
        ctx = classify(body, token)[0]
        self.add(
            Finding(
                kind="stored",
                severity="HIGH",
                method="POST",
                url=action_url,
                param=param,
                context=ctx,
                detail="probe muncul lagi di GET berikutnya — data tersimpan, verifikasi manual",
                evidence=snippet(body, idx),
            )
        )

    # -- crawl ---------------------------------------------------------------
    def run(self) -> None:
        queue: list[tuple[str, int]] = [(self.base, 0)]
        while queue and self.pages < self.args.max_pages:
            url, depth = queue.pop(0)
            url = urllib.parse.urldefrag(url)[0]
            if url in self.visited or not same_host(url, self.base) or not self.allowed(url):
                continue
            if not url.lower().startswith(("http://", "https://")):
                continue
            self.visited.add(url)

            status, final, headers, body = self.f.request(url)
            if status == 0 or not body:
                self.errors.append(f"GET {url} -> status {status}")
                continue
            ctype = headers.get("Content-Type", "")
            if "html" not in ctype.lower() and body[:200].lstrip()[:1] not in ("<", ""):
                continue
            self.pages += 1
            if len(self.sample_pages) < SAMPLE_PAGES:
                self.sample_pages.append(final)

            page = parse_page(body)

            if self.args.dom:
                for finding in dom_scan(page.scripts, final):
                    self.add(finding)

            # parameter GET yang sudah ada di URL ini
            split = urllib.parse.urlsplit(url)
            for param in urllib.parse.parse_qs(split.query, keep_blank_values=True):
                key = ("GET", split.path, param)
                if key in self.tested:
                    continue
                self.tested.add(key)
                self.probe(url, param, "GET", url)

            # form
            if self.args.forms:
                self.scan_forms(page, final)

            if depth < self.args.depth:
                for href in page.links:
                    absolute = urllib.parse.urljoin(final, href)
                    if same_host(absolute, self.base) and absolute not in self.visited:
                        queue.append((absolute, depth + 1))

        self.header_scan()

    def header_scan(self) -> None:
        """Uji refleksi nilai header (Referer/UA/XFF) di body — sumber XSS yang sering terlewat."""
        if not self.args.header_tests:
            return
        for page_url in self.sample_pages:
            for header in HEADER_TESTS:
                token = rand_token()
                try:
                    status, _, _, body = self.f.request(page_url, extra_headers={header: token + TAIL})
                except Budget:
                    return
                if status == 0 or not body:
                    continue
                hit = classify(body, token)
                if hit is None:
                    continue
                ctx, raw, idx = hit
                verdict = assess(ctx, raw)
                if verdict is None:
                    self.encoded += 1
                    continue
                severity, detail = verdict
                self.add(
                    Finding(
                        kind="header",
                        severity=severity,
                        method="GET",
                        url=page_url,
                        param=header,
                        context=ctx,
                        detail=f"nilai header {header} dipantulkan mentah — {detail}",
                        evidence=snippet(body, idx),
                        hint=f"curl -s -H '{header}: xs\"<>' {page_url} | grep -n 'xs'",
                    )
                )

    def scan_forms(self, page: PageParser, page_url: str) -> None:
        for form in page.forms:
            action = urllib.parse.urljoin(page_url, form["action"] or page_url)
            if not same_host(action, self.base):
                continue
            method = "POST" if form["method"] == "post" else "GET"
            for inp in form["inputs"]:
                name = inp["name"]
                if not name or inp["type"] in SKIP_INPUT_TYPES:
                    continue
                key = (method, urllib.parse.urlsplit(action).path, name)
                if key in self.tested:
                    continue
                self.tested.add(key)
                if method == "GET":
                    split = urllib.parse.urlsplit(action)
                    query = urllib.parse.parse_qs(split.query, keep_blank_values=True)
                    query.setdefault(name, [""])
                    action_with = urllib.parse.urlunsplit(
                        split._replace(query=urllib.parse.urlencode(query, doseq=True))
                    )
                    self.probe(action_with, name, "GET", page_url)
                else:
                    self.probe(action, name, "POST", page_url, form=form)


# ---------------------------------------------------------------------------- CLI


def normalise(raw: str, scheme: str) -> str:
    if "://" not in raw:
        port = raw.rsplit(":", 1)[-1] if ":" in raw else ""
        guessed = "https" if (port == "443" or scheme == "https") else "http"
        raw = f"{guessed}://{raw}"
    split = urllib.parse.urlsplit(raw)
    path = split.path if split.path not in ("", "/") else ""
    return urllib.parse.urlunsplit((split.scheme, split.netloc, path or "/", split.query, ""))


COOKIE_ENV = "XSSCAN_COOKIE"
COOKIE_FILE_ENV = "XSSCAN_COOKIE_FILE"


def parse_cookie_file(path: str) -> str:
    """Baca cookie dari file. Dukung dua format:
    - teks biasa: 'a=1; b=2' (atau dengan prefix 'Cookie:')
    - Netscape cookie file (export browser / `curl -c`), baris tab-separated:
      domain  flag  path  secure  expiry  name  value
    Baris '#' diabaikan. Kalau dua-duanya ada, digabung jadi satu header.
    """
    with open(path, encoding="utf-8", errors="replace") as fh:
        raw = fh.read()

    pairs: list[str] = []
    plain: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            # komentar / header Netscape; baris '#HttpOnly_' tetap data
            if not line.startswith("#HttpOnly_"):
                continue
            line = line[len("#HttpOnly_"):]
        fields = line.split("\t")
        if len(fields) >= 7:
            name, value = fields[-2].strip(), fields[-1].strip()
            if name:
                pairs.append(f"{name}={value}")
        else:
            plain.append(line)

    text = " ".join(plain) if plain else ""
    if text.lower().startswith("cookie:"):
        text = text[len("cookie:"):].strip()
    pieces = [p.strip().rstrip(";") for p in text.split(";") if p.strip()] + pairs
    return "; ".join(pieces)


def resolve_cookie(args) -> tuple[str, str]:
    """Tentukan cookie yang dipakai. Urutan prioritas (yang pertama menang):
    --cookie  >  --cookie-file / $XSSCAN_COOKIE_FILE  >  $XSSCAN_COOKIE
    Kembalikan (nilai, label sumber). Keluar exit 2 kalau file tidak terbaca.
    """
    if args.cookie:
        return args.cookie.strip(), "--cookie"

    path = args.cookie_file or os.environ.get(COOKIE_FILE_ENV, "")
    if path:
        try:
            value = parse_cookie_file(path)
        except OSError as exc:
            print(C.med(f"Gagal baca cookie file: {exc}"), file=sys.stderr)
            print("  Isi file dengan 'nama=nilai; nama2=nilai2' atau export Netscape.", file=sys.stderr)
            raise SystemExit(2)
        if not value:
            print(C.med(f"Cookie file kosong / tidak berisi pasangan nama=nilai: {path}"), file=sys.stderr)
            raise SystemExit(2)
        return value, path

    env = os.environ.get(COOKIE_ENV, "").strip()
    if env:
        return env, f"${COOKIE_ENV}"
    return "", ""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="xsscan",
        description="Scanner XSS untuk sistem yang kamu miliki / berwenang menguji.",
    )
    ap.add_argument("-d", "--domain", required=True, help="target: domain.com, host:port, atau URL penuh")
    ap.add_argument("--authorized", action="store_true", help="konfirmasi bahwa kamu berwenang menguji target")
    ap.add_argument("--scheme", choices=["http", "https"], default="http", help="skema default kalau tidak ditulis")
    ap.add_argument("--max-pages", type=int, default=25)
    ap.add_argument("--max-requests", type=int, default=250)
    ap.add_argument("--delay", type=float, default=0.25, help="jeda antar request (detik)")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--depth", type=int, default=2, help="kedalaman crawl dari URL awal")
    ap.add_argument("--no-forms", action="store_true", help="lewati pengujian form")
    ap.add_argument("--no-stored", action="store_true", help="jangan submit probe (tanpa cek stored)")
    ap.add_argument("--no-dom", action="store_true", help="lewati analisis statis DOM XSS")
    ap.add_argument("--no-header-tests", action="store_true", help="lewati uji refleksi via header")
    ap.add_argument(
        "--cookie",
        default="",
        help="cookie sesi, mis. 'session=abc; theme=dark' — untuk scan area setelah login "
        "(terlihat di shell history; lebih aman pakai --cookie-file atau $XSSCAN_COOKIE)",
    )
    ap.add_argument(
        "--cookie-file",
        metavar="PATH",
        help="file berisi cookie: teks 'a=1; b=2', format Netscape (export browser/curl), "
        "atau $XSSCAN_COOKIE_FILE",
    )
    ap.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="'Nama: nilai'",
        help="header tambahan di semua request (boleh diulang)",
    )
    ap.add_argument("--json", metavar="PATH", help="simpan laporan JSON")
    ap.add_argument("--version", action="version", version=f"xsscan {VERSION}")
    args = ap.parse_args(argv)

    args.forms = not args.no_forms
    args.stored = not args.no_stored
    args.dom = not args.no_dom
    args.header_tests = not args.no_header_tests

    extra_headers: dict[str, str] = {}
    for raw in args.header:
        if ":" not in raw:
            ap.error(f"--header harus berformat 'Nama: nilai', dapat: {raw!r}")
        name, _, value = raw.partition(":")
        extra_headers[name.strip()] = value.strip()
    args.extra_headers = extra_headers
    cookie, cookie_src = resolve_cookie(args)
    args.cookie = cookie

    if not args.authorized:
        if not sys.stdin.isatty():
            print(C.med("Ditolak: butuh konfirmasi otorisasi."), file=sys.stderr)
            print(
                "  Tool ini hanya untuk aset milikmu sendiri atau target dengan izin tertulis.\n"
                "  Jalankan interaktif, atau tambahkan --authorized kalau kamu berwenang.",
                file=sys.stderr,
            )
            return 2
        print(C.med(f"Target: {args.domain}"))
        print("Saya berwenang menguji target ini? [ya/tidak] ", end="", flush=True)
        try:
            answer = input().strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("ya", "y", "yes"):
            print("Dibatalkan. Tidak ada request yang dikirim.", file=sys.stderr)
            return 2

    base = normalise(args.domain, args.scheme)
    fetcher = Fetcher(
        args.delay,
        args.timeout,
        args.max_requests,
        headers=args.extra_headers,
        cookie=args.cookie,
    )

    print(C.dim(f"xsscan {VERSION} — target {base}"))
    print(C.dim("mode non-destruktif: probe penanda, tanpa eksekusi JS, tanpa pencurian cookie"))
    if cookie_src:
        jumlah = len([p for p in cookie.split(";") if "=" in p])
        print(C.dim(f"cookie: {jumlah} pasangan dari {cookie_src} (nilai tidak ditampilkan)"))
        if cookie_src == "--cookie":
            print(
                C.dim(
                    "  tips: cookie di argumen CLI ikut tercatat di shell history; "
                    "pakai --cookie-file atau $XSSCAN_COOKIE kalau mau lebih aman"
                )
            )
    if args.extra_headers:
        print(C.dim(f"header tambahan: {', '.join(args.extra_headers)}"))
    print()

    scanner = Scanner(fetcher, base, args)
    started = time.strftime("%Y-%m-%d %H:%M:%S")

    status, final, _, _ = fetcher.request(base)
    if status == 0 and "://" not in args.domain:
        alt = base.replace("http://", "https://", 1) if base.startswith("http://") else base.replace("https://", "http://", 1)
        status, final, _, _ = fetcher.request(alt)
        if status:
            base = alt
            scanner.base = alt
    if status == 0:
        print(C.high(f"Tidak bisa terhubung ke {base}"), file=sys.stderr)
        return 2

    try:
        scanner.run()
    except Budget as exc:
        print(C.med(f"Berhenti: {exc}"))

    # -- laporan -----------------------------------------------------------
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings = sorted(scanner.findings, key=lambda f: (order.get(f.severity, 9), f.kind))
    high = sum(1 for f in findings if f.severity == "HIGH")
    med = sum(1 for f in findings if f.severity == "MEDIUM")
    low = sum(1 for f in findings if f.severity == "LOW")

    if findings:
        for f in findings:
            tag = C.high("[HIGH]") if f.severity == "HIGH" else (C.med("[MED] ") if f.severity == "MEDIUM" else C.low("[LOW] "))
            print(f"{tag} {f.kind:<9} {f.method:<4} {f.param:<12} {f.url}")
            print(f"        konteks: {f.context} — {f.detail}")
            if f.evidence:
                print(C.dim(f"        bukti  : …{f.evidence}…"))
            if f.hint:
                print(C.dim(f"        {f.hint}"))
            print()
    else:
        print(C.ok("Tidak ada indikasi XSS dari probe ini."))
        if not scanner.tested:
            print(C.dim("  Catatan: target ini tidak punya parameter URL atau form untuk diuji,"))
            print(C.dim("  jadi hasil bersih di sini berarti 'tidak ada yang bisa disuntik' —"))
            print(C.dim("  bukan bukti aplikasinya aman. Coba target dengan ?id= atau sebuah form."))
        print(C.dim("  Catatan: scanner otomatis tidak menangkap semua kasus (blind XSS,"))
        print(C.dim("  mXSS, logika aplikasi). Tetap lakukan review manual."))

    print(
        f"Ringkasan: {len(findings)} temuan ({high} HIGH, {med} MEDIUM, {low} LOW) | "
        f"{scanner.pages} halaman | {len(scanner.tested)} parameter | "
        f"{fetcher.count} request | {scanner.encoded} refleksi ter-encode (aman)"
    )
    if scanner.skipped_robots:
        print(C.dim(f"  {scanner.skipped_robots} URL dilewati karena robots.txt"))
    if scanner.errors:
        print(C.dim(f"  {len(scanner.errors)} request gagal (timeout/status)"))

    if args.json:
        payload = {
            "tool": "xsscan",
            "version": VERSION,
            "target": base,
            "started": started,
            "stats": {
                "pages": scanner.pages,
                "params_tested": len(scanner.tested),
                "requests": fetcher.count,
                "encoded_reflections": scanner.encoded,
                "skipped_robots": scanner.skipped_robots,
            },
            "findings": [asdict(f) for f in findings],
        }
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
        print(C.dim(f"Laporan JSON: {args.json}"))

    return 1 if (high or med) else 0


if __name__ == "__main__":
    sys.exit(main())
