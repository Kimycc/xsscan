#!/usr/bin/env bash
# verify.sh — bukti yang bisa diulang: deteksi (selftest) + guardrail + kontrak output.
# Pakai: ./verify.sh [port]        port opsional; default port acak yang bebas.
set -uo pipefail
cd "$(dirname "$0")"

PORT="${1:-$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')}"

echo "== 1/2  deteksi: selftest.sh (lab + scan + assert JSON) =="
./selftest.sh "$PORT" || exit 1

echo
echo "== 2/2  guardrail & kontrak (lab port $PORT) =="
python3 - "$PORT" <<'PY'
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.abspath(sys.argv[0])) or "."
PY_BIN = sys.executable or "python3"
port = int(sys.argv[1])
base = f"127.0.0.1:{port}"

lab = subprocess.Popen(
    [PY_BIN, os.path.join(ROOT, "lab", "vuln_lab.py"), str(port)],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
tmp = tempfile.mkdtemp(prefix="xsscan-verify-")


def run(args, stdin=subprocess.DEVNULL):
    return subprocess.run([PY_BIN, os.path.join(ROOT, "xsscan.py"), *args],
                          capture_output=True, text=True, stdin=stdin, timeout=240)


try:
    for _ in range(60):
        try:
            urllib.request.urlopen(f"http://{base}/", timeout=2).read()
            break
        except Exception:
            time.sleep(0.1)

    report = os.path.join(tmp, "full.json")
    off_report = os.path.join(tmp, "off.json")
    full = run(["-d", base, "--authorized", "--delay", "0", "--json", report])
    off = run(["-d", base, "--authorized", "--delay", "0", "--no-header-tests",
               "--no-dom", "--no-stored", "--json", off_report])

    data = json.load(open(report, encoding="utf-8"))
    findings = data["findings"]
    off_findings = json.load(open(off_report, encoding="utf-8"))["findings"]

    # port yang dijamin tertutup -> scanner harus menolak (exit 2), bukan crash
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    dead = s.getsockname()[1]
    s.close()

    refused = run(["-d", base])                       # non-TTY tanpa --authorized
    dead_target = run(["-d", f"127.0.0.1:{dead}", "--authorized", "--delay", "0"])
    bad_header = run(["-d", base, "--authorized", "--header", "tanpa-titik-dua"])

    obligations = {
        "kind", "severity", "method", "url", "param", "context", "detail", "evidence", "line", "hint",
    }
    dom = [f for f in findings if f["kind"] == "dom"]
    dupes = len(findings) - len({(f["kind"], f["url"], f["param"], f["severity"]) for f in findings})

    checks = [
        ("tanpa --authorized di non-TTY -> exit 2", refused.returncode == 2),
        ("target tak terjangkau -> exit 2 (bukan crash)", dead_target.returncode == 2),
        ("--header tanpa ':' -> ditolak exit 2", bad_header.returncode == 2),
        ("ada temuan -> exit code 1", full.returncode == 1),
        ("semua finding punya field kontrak lengkap",
         all(obligations <= set(f) for f in findings)),
        ("finding DOM punya nomor baris + perintah cek",
         bool(dom) and all(f["line"] and "sed -n" in f["hint"] for f in dom)),
        ("tidak ada temuan duplikat (kind,url,param,severity)", dupes == 0),
        ("robots.txt dipatuhi (skipped_robots >= 1)",
         data["stats"]["skipped_robots"] >= 1),
        ("/private (Disallow) tidak discan",
         not any("/private" in f["url"] for f in findings)),
        ("--no-dom/--no-stored/--no-header-tests dihormati",
         not any(f["kind"] in ("dom", "stored", "header") for f in off_findings)),
        ("stats konsisten (requests > pages, params >= 1)",
         data["stats"]["requests"] > data["stats"]["pages"] and data["stats"]["params_tested"] >= 1),
    ]

    for name, ok in checks:
        print(("  ok   " if ok else "  FAIL ") + name)

    bad = [n for n, ok in checks if not ok]
    print(f"\n{len(checks) - len(bad)}/{len(checks)} cek guardrail lulus")
    sys.exit(1 if bad else 0)
finally:
    lab.terminate()
    try:
        lab.wait(timeout=5)
    except Exception:
        lab.kill()
    for name in os.listdir(tmp):
        os.unlink(os.path.join(tmp, name))
    os.rmdir(tmp)
PY
status=$?

echo
if [ "$status" -eq 0 ]; then
	echo "VERIFY OK — deteksi, guardrail, dan kontrak output semuanya terbukti."
else
	echo "VERIFY GAGAL" >&2
fi
exit "$status"
