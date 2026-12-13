#!/usr/bin/env bash
# Selftest: jalankan lab rentan lokal, lalu pastikan xsscan menemukan semua kasus
# dan TIDAK melaporkan kontrol negatif (/safe) atau area login tanpa cookie.
# Pakai: ./selftest.sh [port]
set -uo pipefail
cd "$(dirname "$0")"

PORT="${1:-8123}"
REPORT_ANON=/tmp/xsscan-selftest-anon.json
REPORT_AUTH=/tmp/xsscan-selftest-auth.json
LOG=/tmp/xsscan-selftest.log

python3 lab/vuln_lab.py "$PORT" >/tmp/xsscan-lab.log 2>&1 &
LAB_PID=$!
trap 'kill "$LAB_PID" 2>/dev/null' EXIT

for _ in $(seq 1 50); do
	curl -sf -o /dev/null "http://127.0.0.1:$PORT/" && break
	sleep 0.1
done

# run 1: tanpa cookie (hanya area publik)
./xsscan.py -d "127.0.0.1:$PORT" --authorized --delay 0 --json "$REPORT_ANON" >"$LOG" 2>&1
# exit code 1 = ada temuan (yang kita harapkan), 0/2 = gagal
if [ $? -gt 1 ]; then
	echo "FAIL: xsscan gagal jalan, lihat $LOG" >&2
	exit 1
fi

# run 2: dengan cookie sesi (harus menjangkau area login + stored XSS di sana)
./xsscan.py -d "127.0.0.1:$PORT" --authorized --delay 0 --cookie 'lab_session=1' \
	--json "$REPORT_AUTH" >>"$LOG" 2>&1
if [ $? -gt 1 ]; then
	echo "FAIL: xsscan (dengan cookie) gagal jalan, lihat $LOG" >&2
	exit 1
fi

python3 - "$REPORT_ANON" "$REPORT_AUTH" <<'PY'
import json
import sys

anon = json.load(open(sys.argv[1], encoding="utf-8"))["findings"]
auth = json.load(open(sys.argv[2], encoding="utf-8"))["findings"]


def has(findings, kind, param, path):
    return any(f["kind"] == kind and f["param"] == param and path in f["url"] for f in findings)


checks = [
    # deteksi dasar
    ("reflected q di /search", has(anon, "reflected", "q", "/search")),
    ("reflected name di /profile (atribut)", has(anon, "reflected", "name", "/profile")),
    ("reflected comment lewat POST", has(anon, "reflected", "comment", "/comment")),
    ("stored comment terdeteksi", has(anon, "stored", "comment", "/")),
    ("indikasi DOM di /dom", has(anon, "dom", "-", "/dom")),
    # sink baru
    ("React dangerouslySetInnerHTML di /spa", has(anon, "dom", "-", "/spa")),
    # header
    ("refleksi header Referer di /header", has(anon, "header", "Referer", "/header")),
    # kontrol negatif
    ("/safe TIDAK dilaporkan", not any("/safe" in f["url"] for f in anon)),
    ("/auth TIDAK terlihat tanpa cookie", not any("/auth" in f["url"] for f in anon)),
    # cookie: area login jadi terjangkau
    ("cookie membuka /auth", any("/auth" in f["url"] for f in auth)),
    ("stored XSS di area login (/auth)", has(auth, "stored", "comment", "/auth")),
]

for name, ok in checks:
    print(("  ok   " if ok else "  FAIL ") + name)

failed = [name for name, ok in checks if not ok]
print(f"\n{len(checks) - len(failed)}/{len(checks)} cek lulus")
sys.exit(1 if failed else 0)
PY
