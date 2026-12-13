#!/bin/sh
# install.sh — pasang `xsscan` (dan alias `xss`) sebagai command global.
# Aman dijalankan berkali-kali (idempotent). Jalan di dua tempat:
#   1. container Debian/proot-distro  -> symlink ke /usr/local/bin, /usr/bin, ~/.local/bin
#   2. Termux host (Android)          -> wrapper di $PREFIX/bin yang masuk ke container
set -eu

SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SCRIPT="$SRC_DIR/xsscan.py"
BATCH="$SRC_DIR/scan.sh"
[ -f "$SCRIPT" ] || { echo "xsscan.py tidak ada di $SRC_DIR" >&2; exit 1; }
chmod 755 "$SCRIPT"
[ -f "$BATCH" ] && chmod 755 "$BATCH"

CONTAINER="${PD_CONTAINER:-debian}"
TERMUX_BIN=/data/data/com.termux/files/usr/bin

# --- 1. di dalam container: symlink biasa -----------------------------------
if [ -w /usr/local/bin ]; then
  for name in xsscan xss; do
    ln -sf "$SCRIPT" "/usr/local/bin/$name"
    [ -w /usr/bin ] && ln -sf "$SCRIPT" "/usr/bin/$name" 2>/dev/null || true
  done
  [ -f "$BATCH" ] && ln -sf "$BATCH" /usr/local/bin/xsscan-batch 2>/dev/null || true
  [ -w "$HOME/.local/bin" ] 2>/dev/null || mkdir -p "$HOME/.local/bin" 2>/dev/null || true
  [ -w "$HOME/.local/bin" ] && ln -sf "$SCRIPT" "$HOME/.local/bin/xsscan" 2>/dev/null || true
  echo "  container: /usr/local/bin/xsscan, /usr/local/bin/xss, /usr/local/bin/xsscan-batch"
fi

# --- 2. launcher sisi Termux (host Android) --------------------------------
# Dari Termux, /usr/local/bin tidak ada; command harus masuk lewat proot-distro.
if [ -d "$TERMUX_BIN" ] && [ -w "$TERMUX_BIN" ]; then
  for name in xsscan xss; do
    cat > "$TERMUX_BIN/$name" <<EOF
#!/data/data/com.termux/files/usr/bin/sh
# dibuat oleh xsscan/install.sh — jembatan Termux host -> container $CONTAINER
if [ -n "\${PD_CONTAINER}" ] && [ -x /usr/local/bin/xsscan ]; then
  exec /usr/local/bin/xsscan "\$@"
fi
exec proot-distro login $CONTAINER -- /usr/local/bin/xsscan "\$@"
EOF
    chmod 755 "$TERMUX_BIN/$name"
  done
  if [ -f "$BATCH" ]; then
    cat > "$TERMUX_BIN/xsscan-batch" <<EOF
#!/data/data/com.termux/files/usr/bin/sh
# dibuat oleh xsscan/install.sh — batch runner di container $CONTAINER
if [ -n "\${PD_CONTAINER}" ] && [ -x /usr/local/bin/xsscan-batch ]; then
  exec /usr/local/bin/xsscan-batch "\$@"
fi
exec proot-distro login $CONTAINER -- /usr/local/bin/xsscan-batch "\$@"
EOF
    chmod 755 "$TERMUX_BIN/xsscan-batch"
  fi
  echo "  termux   : $TERMUX_BIN/xsscan, $TERMUX_BIN/xss, $TERMUX_BIN/xsscan-batch"
fi

echo
echo "selesai. Coba (di terminal yang sama jalankan 'hash -r' dulu):"
echo "  xsscan --version"
echo "  xsscan -d domain.com            # minta konfirmasi [ya/tidak]"
echo "  xsscan -d domain.com --authorized"
echo "  xsscan-batch domain.com         # 3 run sekaligus, laporan per-target"
