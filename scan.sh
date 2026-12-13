#!/usr/bin/env bash
# scan.sh — jalankan beberapa kombinasi flag AMAN sekaligus, simpan laporan per-target.
#
# Pakai:
#   ./scan.sh domain.com
#   ./scan.sh domain.com --cookie-file ~/.xs-cookie
#   ./scan.sh domain.com --with-stored          # ikut submit 1 probe ke tiap form
#   ./scan.sh domain.com --quick                # cuma 1 run (baseline), paling cepat
#   ./scan.sh 127.0.0.1:8099 --out /tmp/laporan
#
# Semua run memakai --authorized (kamu yang menjalankan = kamu yang menyatakan berwenang).
# Non-destruktif: token teks + "'<>, tanpa <script>, tanpa pencurian cookie.
set -uo pipefail

TARGET=""
COOKIE_FILE="${XSSCAN_COOKIE_FILE:-}"
OUT_ROOT="${XSSCAN_REPORTS:-$HOME/xsscan-reports}"
DELAY="${XSSCAN_DELAY:-0.25}"
WITH_STORED=0
QUICK=0

usage() {
	cat <<'EOF'
scan.sh — batch scan XSS non-destruktif, laporan disimpan per-target.

  scan.sh <domain|host:port|URL> [opsi]

Opsi:
  --cookie-file PATH   cookie sesi dari file (teks 'a=1; b=2' atau export Netscape)
  --with-stored        izinkan submit probe ke form (uji stored XSS; menulis 1 baris/field)
  --quick              hanya 1 run baseline (paling cepat, paling sedikit request)
  --delay DETIK        jeda antar request (default 0.25; 0 = agresif, hati-hati)
  --out DIR            folder laporan (default ~/xsscan-reports)
  -h, --help           tampilkan bantuan ini

Env: XSSCAN_COOKIE_FILE, XSSCAN_REPORTS, XSSCAN_DELAY
Exit: 0 = bersih/cuma LOW, 1 = ada HIGH/MEDIUM, 2 = gagal jalan.
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	-h | --help) usage; exit 0 ;;
	--cookie-file) COOKIE_FILE="${2:-}"; shift 2 ;;
	--cookie-file=*) COOKIE_FILE="${1#*=}"; shift ;;
	--with-stored) WITH_STORED=1; shift ;;
	--quick) QUICK=1; shift ;;
	--delay) DELAY="${2:-0.25}"; shift 2 ;;
	--delay=*) DELAY="${1#*=}"; shift ;;
	--out) OUT_ROOT="${2:-}"; shift 2 ;;
	--out=*) OUT_ROOT="${1#*=}"; shift ;;
	-*) echo "opsi tidak dikenal: $1 (coba --help)" >&2; exit 2 ;;
	*)
		if [ -n "$TARGET" ]; then echo "target cuma boleh satu: $1" >&2; exit 2; fi
		TARGET="$1"; shift ;;
	esac
done

[ -n "$TARGET" ] || { usage >&2; exit 2; }
command -v xsscan >/dev/null 2>&1 || {
	echo "xsscan tidak ada di PATH. Jalankan dulu: bash /root/xsscan/install.sh" >&2
	exit 2
}
if [ -n "$COOKIE_FILE" ] && [ ! -r "$COOKIE_FILE" ]; then
	echo "cookie file tidak bisa dibaca: $COOKIE_FILE" >&2
	exit 2
fi

SAFE=$(printf '%s' "$TARGET" | tr -c 'A-Za-z0-9._-' '_')
STAMP=$(date +%Y%m%d-%H%M%S)
DIR="$OUT_ROOT/$SAFE/$STAMP"
mkdir -p "$DIR" || exit 2

COMMON=(-d "$TARGET" --authorized --delay "$DELAY")
[ -n "$COOKIE_FILE" ] && COMMON+=(--cookie-file "$COOKIE_FILE")

# nama run -> flag tambahan. Semua tanpa --no-* yang mematikan deteksi inti.
RUNS=("01-baseline|--no-stored")
if [ "$QUICK" -eq 0 ]; then
	RUNS+=("02-deep|--no-stored --depth 3 --max-pages 50 --max-requests 400")
	RUNS+=("03-getonly|--no-stored --no-forms")
	[ "$WITH_STORED" -eq 1 ] && RUNS+=("04-stored|--depth 1 --max-pages 15")
else
	[ "$WITH_STORED" -eq 1 ] && RUNS=("01-baseline-dengan-stored|")
fi

echo "target    : $TARGET"
echo "laporan   : $DIR"
[ -n "$COOKIE_FILE" ] && echo "cookie    : dari $COOKIE_FILE"
echo "run       : ${#RUNS[@]} | jeda ${DELAY}s"
[ "$WITH_STORED" -eq 0 ] && echo "catatan   : cek stored dimatikan; probe POST form tetap jalan (itu cara deteksi reflected POST)"
echo

i=0
for entry in "${RUNS[@]}"; do
	i=$((i + 1))
	name="${entry%%|*}"
	flags="${entry#*|}"
	printf '[%d/%d] %-14s ' "$i" "${#RUNS[@]}" "$name"
	start=$(date +%s)
	# shellcheck disable=SC2086  # flags memang sengaja dipecah jadi kata
	xsscan "${COMMON[@]}" $flags --json "$DIR/$name.json" >"$DIR/$name.log" 2>&1
	rc=$?
	dur=$(($(date +%s) - start))
	case "$rc" in
	0) hasil="bersih/LOW" ;;
	1) hasil="ADA TEMUAN" ;;
	*) hasil="GAGAL" ;;
	esac
	printf '%s (%ss)\n' "$hasil" "$dur"
	if [ "$rc" -eq 2 ]; then
		echo
		echo "run '$name' gagal — 20 baris terakhir log:" >&2
		tail -n 20 "$DIR/$name.log" >&2
		echo
		echo "berhenti. sebagai gantinya, coba jalankan manual:" >&2
		echo "  xsscan ${COMMON[*]} $flags" >&2
		exit 2
	fi
done

echo
python3 - "$DIR" "$TARGET" <<'PY'
import glob
import json
import os
import sys

report_dir, target = sys.argv[1], sys.argv[2]
seen, findings, runs, requests = {}, [], 0, 0

for path in sorted(glob.glob(os.path.join(report_dir, "*.json"))):
    try:
        data = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        continue
    runs += 1
    requests += data.get("stats", {}).get("requests", 0)
    for f in data.get("findings", []):
        key = (f.get("kind"), f.get("url"), f.get("param"))
        # simpan yang severity-nya paling berat kalau muncul di beberapa run
        order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        if key not in seen or order.get(f["severity"], 3) < order.get(seen[key]["severity"], 3):
            seen[key] = f

findings = list(seen.values())
findings.sort(key=lambda f: ({"HIGH": 0, "MEDIUM": 1, "LOW": 2}.get(f["severity"], 3), f["url"]))
hitung = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
for f in findings:
    hitung[f["severity"]] = hitung.get(f["severity"], 0) + 1

baris = [f"RINGKASAN — {target}", f"  laporan : {report_dir}",
         f"  run     : {runs} | request: {requests} | temuan unik: {len(findings)}",
         f"  HIGH {hitung['HIGH']}   MEDIUM {hitung['MEDIUM']}   LOW {hitung['LOW']}", ""]

if not findings:
    baris.append("  Tidak ada temuan. Bagus — tapi tetap bukan jaminan bebas XSS:")
    baris.append("  blind XSS, mXSS, dan bug logika tetap perlu review manual.")
else:
    for f in findings:
        baris.append(f"  [{f['severity']}] {f['kind']:<9} {f['method']:<4} {f['param']:<12} {f['url']}")
        if f.get("detail"):
            baris.append(f"        {f['detail']}")
        if f.get("hint"):
            baris.append(f"        {f['hint']}")
    baris += ["", "  Konfirmasi manual: buka URL di atas di browser yang sudah login,",
              "  lalu cek apakah karakternya benar-benar lolos tanpa encode."]

teks = "\n".join(baris)
print(teks)
open(os.path.join(report_dir, "summary.txt"), "w", encoding="utf-8").write(teks + "\n")
sys.exit(1 if hitung["HIGH"] or hitung["MEDIUM"] else 0)
PY
agg=$?

echo
if [ "$agg" -eq 0 ]; then
	echo "SELESAI: bersih / cuma LOW. Detail: $DIR/summary.txt"
else
	echo "SELESAI: ada temuan HIGH/MEDIUM. Mulai dari: $DIR/summary.txt"
fi
exit "$agg"
