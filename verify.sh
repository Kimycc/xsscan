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
import shutil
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


def run(args, stdin=subprocess.DEVNULL, env=None):
    return subprocess.run([PY_BIN, os.path.join(ROOT, "xsscan.py"), *args],
                          capture_output=True, text=True, stdin=stdin, timeout=240,
                          env={**os.environ, **(env or {})})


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

    # --- sumber cookie: --cookie-file (teks & Netscape), env, prioritas, error ---
    ck_plain = os.path.join(tmp, "cookie.txt")
    ck_net = os.path.join(tmp, "cookie.netscape")
    ck_empty = os.path.join(tmp, "cookie.kosong")
    open(ck_plain, "w").write("lab_session=1\n")
    open(ck_net, "w").write(
        "# Netscape HTTP Cookie File\n"
        "127.0.0.1\tFALSE\t/\tFALSE\t0\tlab_session\t1\n"
    )
    open(ck_empty, "w").write("\n# cuma komentar\n")

    def reaches_auth(res):
        return res.returncode == 1 and "/auth" in res.stdout + ""

    d = ["--authorized", "--delay", "0", "--no-stored"]
    r_file = run(["-d", base, *d, "--cookie-file", ck_plain], env={"XSSCAN_COOKIE": ""})
    r_net = run(["-d", base, *d, "--cookie-file", ck_net], env={"XSSCAN_COOKIE": ""})
    r_env = run(["-d", base, *d], env={"XSSCAN_COOKIE": "lab_session=1"})
    r_prec = run(["-d", base, *d, "--cookie", "lab_session=0"], env={"XSSCAN_COOKIE": "lab_session=1"})
    r_miss = run(["-d", base, *d, "--cookie-file", os.path.join(tmp, "tidak-ada.txt")])
    r_empty = run(["-d", base, *d, "--cookie-file", ck_empty])
    r_cli = run(["-d", base, *d, "--cookie", "lab_session=1"])

    # --- batch runner: scan.sh ---
    scan_out = os.path.join(tmp, "scan-out")
    r_scan = subprocess.run(["bash", os.path.join(ROOT, "scan.sh"), base, "--quick",
                             "--delay", "0", "--out", scan_out],
                            capture_output=True, text=True, timeout=300,
                            env={**os.environ, "XSSCAN_COOKIE": ""})
    summaries = [os.path.join(root, "summary.txt")
                 for root, _, files in os.walk(scan_out) if "summary.txt" in files]
    r_scan_dead = subprocess.run(["bash", os.path.join(ROOT, "scan.sh"), f"127.0.0.1:{dead}",
                                  "--quick", "--delay", "0", "--out", os.path.join(tmp, "scan-dead")],
                                 capture_output=True, text=True, timeout=120)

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
        ("--cookie-file (teks) membuka /auth", reaches_auth(r_file)),
        ("--cookie-file (format Netscape) membuka /auth", reaches_auth(r_net)),
        ("$XSSCAN_COOKIE membuka /auth", reaches_auth(r_env)),
        ("--cookie menang atas $XSSCAN_COOKIE", not reaches_auth(r_prec)),
        ("cookie-file tidak ada -> exit 2", r_miss.returncode == 2),
        ("cookie-file tanpa pasangan -> exit 2", r_empty.returncode == 2),
        ("nilai cookie tidak pernah dicetak ke stdout",
         all("lab_session=1" not in res.stdout for res in (full, r_cli, r_file, r_net, r_env))),
        ("scan.sh --quick jalan & exit 1 (lab ada HIGH)", r_scan.returncode == 1),
        ("scan.sh menulis summary.txt + ringkasan",
         bool(summaries) and "RINGKASAN" in open(summaries[0], encoding="utf-8").read()),
        ("scan.sh target mati -> exit 2 + saran manual",
         r_scan_dead.returncode == 2 and "jalankan manual" in r_scan_dead.stderr),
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
    shutil.rmtree(tmp, ignore_errors=True)
PY
status=$?

echo
if [ "$status" -eq 0 ]; then
	echo "VERIFY OK — deteksi, guardrail, dan kontrak output semuanya terbukti."
else
	echo "VERIFY GAGAL" >&2
fi
exit "$status"
