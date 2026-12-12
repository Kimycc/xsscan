#!/usr/bin/env bash
# Selftest: jalankan lab rentan lokal, lalu pastikan xsscan menemukan semua kasus
# dan TIDAK melaporkan kontrol negatif (/safe).
# Pakai: ./selftest.sh [port]
set -uo pipefail
cd "$(dirname "$0")"

PORT="${1:-8123}"
REPORT=/tmp/xsscan-selftest.json
LOG=/tmp/xsscan-selftest.log

python3 lab/vuln_lab.py "$PORT" >/tmp/xsscan-lab.log 2>&1 &
LAB_PID=$!
trap 'kill "$LAB_PID" 2>/dev/null' EXIT

for _ in $(seq 1 50); do
	curl -sf -o /dev/null "http://127.0.0.1:$PORT/" && break
	sleep 0.1
done

./xsscan.py -d "127.0.0.1:$PORT" --authorized --delay 0 --json "$REPORT" >"$LOG" 2>&1
# exit code 1 = ada temuan (yang kita harapkan), 0/2 = gagal
if [ $? -gt 1 ]; then
	echo "FAIL: xsscan gagal jalan, lihat $LOG" >&2
	exit 1
fi

python3 - "$REPORT" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
findings = report["findings"]


def has(kind: str, param: str, path: str) -> bool:
    return any(f["kind"] == kind and f["param"] == param and path in f["url"] for f in findings)


checks = [
    ("reflected q di /search", has("reflected", "q", "/search")),
    ("reflected name di /profile (atribut)", has("reflected", "name", "/profile")),
    ("reflected comment lewat POST", has("reflected", "comment", "/comment")),
    ("stored comment terdeteksi", has("stored", "comment", "/comment")),
    ("indikasi DOM di /dom", has("dom", "-", "/dom")),
    ("/safe TIDAK dilaporkan", not any("/safe" in f["url"] for f in findings)),
]

for name, ok in checks:
    print(("  ok   " if ok else "  FAIL ") + name)

failed = [name for name, ok in checks if not ok]
print(f"\n{len(checks) - len(failed)}/{len(checks)} cek lulus")
sys.exit(1 if failed else 0)
PY
