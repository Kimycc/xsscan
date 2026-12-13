# xsscan

Scanner XSS untuk sistem **milikmu sendiri** atau target yang kamu punya izin tertulis
mengujinya. Non-destruktif: hanya menanam penanda teks + karakter pembatas, tidak
mengeksekusi JavaScript, tidak mencuri cookie, tidak menyentuh data selain satu probe
pada form (bisa dimatikan).

## Pasang

```bash
cd /root/xsscan && ./install.sh     # symlink di container + launcher di Termux
hash -r                            # buang cache command di shell lama
xsscan --version
```

`install.sh` menangani dua lingkungan sekaligus:

* **container Debian (proot-distro)** — symlink `xsscan` + `xss` ke
  `/usr/local/bin` dan `/usr/bin`, plus `~/.local/bin`.
* **Termux host (Android)** — `/usr/local/bin` tidak ada di sana, jadi dibuat
  wrapper di `$PREFIX/bin` yang menjalankan `proot-distro login debian -- /usr/local/bin/xsscan`.
  Dari Termux pun command-nya tetap `xsscan -d domain.com`.

Tidak butuh dependensi — Python 3.10+ stdlib saja.

## Pakai

```bash
xsscan -d domain.com          # sesederhana ini; akan minta konfirmasi otorisasi
xsscan -d https://domain.com --json laporan.json
xsscan -d 127.0.0.1:8099 --authorized --no-stored
xsscan -d domain.com --depth 3 --max-pages 60 --delay 0.5
# area setelah login (stored XSS di dashboard/admin baru kelihatan kalau ada sesi)
xsscan -d domain.com --cookie 'session=abc123; theme=dark'
xsscan -d domain.com --header 'X-Internal-Key: rahasia'
```

Di skrip/CI (tanpa TTY) flag `--authorized` wajib. Tanpa itu tool menolak jalan.

## Batch: satu perintah, banyak run

Kalau nggak mau ngetik flag panjang tiap kali, pakai `scan.sh` (atau `xsscan-batch` kalau
sudah di-install). Dia menjalankan beberapa kombinasi aman, menyimpan laporan per-target,
lalu meringkas temuan yang sama antar-run jadi satu baris:

```bash
./scan.sh domain.com                        # 3 run: baseline, deep, GET-only
./scan.sh domain.com --cookie-file ~/.xs-cookie
./scan.sh domain.com --quick                # 1 run saja, paling cepat
./scan.sh domain.com --with-stored          # izinkan cek stored (submit probe ke form)
./scan.sh domain.com --out /tmp/laporan --delay 0.5
```

Hasilnya ada di `~/xsscan-reports/<target>/<tanggal-jam>/`:

```
01-baseline.json   01-baseline.log     <- JSON + log tiap run
02-deep.json       02-deep.log
03-getonly.json    03-getonly.log
summary.txt                            <- ringkasan gabungan, temuan duplikat dibuang
```

Exit code-nya sama logikanya dengan `xsscan`: `0` bersih/cuma LOW, `1` ada HIGH/MEDIUM,
`2` gagal jalan (mis. target mati) — di kasus itu dia berhenti dan mencetak perintah
`xsscan` manual untuk kamu jalankan sendiri. Default `--delay 0.25`; 3 run maksimal
±900 request, jadi siapkan beberapa menit untuk situs nyata.

## Kalau hasilnya kosong

`xsscan -d example.com` memang melaporkan 0 temuan — bukan karena tool-nya rusak, tapi
karena example.com halaman statis tanpa parameter URL dan tanpa form. Tidak ada titik
suntik yang bisa diuji. Hasil bersih hanya berarti sesuatu kalau jumlah **parameter**
di ringkasan > 0. Untuk melihat tool benar-benar bekerja, jalankan lab lokal:

```bash
python3 lab/vuln_lab.py 8099 &
xsscan -d 127.0.0.1:8099 --authorized                       # 6 temuan, exit 1
xsscan -d 127.0.0.1:8099 --authorized --cookie 'lab_session=1'   # 8 temuan (area login)
```

Kalau `xsscan` malah "command not found":

1. `hash -r` dulu — bash menyimpan hasil "tidak ketemu" dan tidak mencarinya lagi.
2. Masih gagal? Berarti shell-mu di **Termux host**, bukan di container. Cek
   `echo $PATH` — kalau berisi `/data/data/com.termux/files/...` dan
   `ls /usr/local/bin` bilang "No such file", jalankan `./install.sh` sekali lagi
   (atau langsung `proot-distro login debian -- /usr/local/bin/xsscan --version`).
3. Darurat, tanpa command apa pun: `proot-distro login debian -- python3 /root/xsscan/xsscan.py -d domain.com --authorized`.

| Flag | Arti |
| --- | --- |
| `-d, --domain` | target: `domain.com`, `host:port`, atau URL penuh |
| `--authorized` | konfirmasi izin (wajib di mode non-interaktif) |
| `--depth` | kedalaman crawl (default 2) |
| `--max-pages` / `--max-requests` | batas crawl / request (default 25 / 250) |
| `--delay` | jeda antar request, detik (default 0.25) |
| `--no-forms` / `--no-stored` / `--no-dom` | matikan pengujian form / submit probe / analisis DOM |
| `--no-header-tests` | matikan uji refleksi via header (Referer/UA/XFF) |
| `--cookie 'name=val; ...'` | cookie sesi untuk menjangkau area setelah login |
| `--cookie-file PATH` | baca cookie dari file (teks `a=1; b=2` atau export Netscape browser/curl) |
| `--header 'Nama: nilai'` | header tambahan di semua request (boleh diulang) |
| `--json PATH` | simpan laporan JSON |

Exit code: `0` bersih atau cuma LOW, `1` ada temuan HIGH/MEDIUM (enak untuk CI), `2` gagal/otorisasi ditolak.

## Yang dideteksi

| Jenis | Cara deteksi |
| --- | --- |
| Reflected (GET & form) | penanda unik dipantulkan; karakter `" ' < >` dicek mentah/ter-encode |
| Attribute breakout | konteks atribut ber-quote / tanpa quote |
| JS string injection | refleksi di dalam blok `<script>` |
| Stored candidate | submit probe lalu GET ulang; kalau masih muncul → tersimpan |
| Header reflection | `Referer`, `User-Agent`, `X-Forwarded-For`, `X-Forwarded-Host`, `Origin` diisi penanda lalu dicek di body — sumber XSS yang sering terlewat di halaman log/error |
| DOM-based (indikasi) | analisis statis: `location.hash/search` + `innerHTML`/`document.write`/`eval` di script yang sama. Dilaporkan dengan **nomor baris** source → sink + perintah `curl | sed -n` untuk cek manual |
| Sanitizer-aware | kalau `escapeHtml()`, `DOMPurify.sanitize()`, `textContent` dll. ada di jalur source→sink, temuan diturunkan ke `LOW` dan ditandai "kemungkinan FALSE POSITIVE" — bukan dihapus, karena cabang lain bisa saja lupa escape |

Sink DOM yang dikenali: `innerHTML`/`outerHTML` (termasuk `+=`), `document.write`, `eval`,
`new Function`, `insertAdjacentHTML`, `setTimeout("…")`, jQuery `.html/.append/.prepend`,
React `dangerouslySetInnerHTML`, Vue `v-html`, `iframe.srcdoc`, `javascript:` URL,
`createContextualFragment`, dan `setAttribute('on*/srcdoc/href/src')`.
Source: `location.search/hash/href`, `document.URL/referrer`, `window.name`, `document.cookie`,
`localStorage/sessionStorage`, `event.data` (postMessage), `new URLSearchParams(...)`.

Output temuan selalu menyebut lokasi yang bisa langsung dibuka:

```text
[LOW]  dom       GET  -            https://contoh.id/
        konteks: inline <script> baris 886 → 921 — ... ada sanitizer 'escapeHtml(...)'
        bukti  : …} alertDiv.innerHTML = msg; } } } else {…
        curl -s https://contoh.id/ | sed -n '886,921p'
        cek   : buka baris 886–921, pastikan SEMUA cabang memakai escapeHtml()

[HIGH] header    GET  Referer      https://contoh.id/header
        konteks: teks HTML — nilai header Referer dipantulkan mentah — tag HTML mentah diterima di body
        bukti  : …<p>Referer kamu: xsla0r6o"'<></p>…
        curl -s -H 'Referer: xs"<>' https://contoh.id/header | grep -n 'xs'
```

Klasifikasi konteks memakai posisi token di HTML asli, jadi laporan menyebut **kenapa**
sebuah titik bahaya (mis. "quote mentah lolos: atribut bisa ditutup lalu disisipi event handler"),
bukan cuma "reflected".

## Batas kejujuran

Scanner otomatis tidak menangkap semuanya: blind XSS (butuh admin panel), mXSS,
JSON/WebSocket body, dan bug logika aplikasi tetap perlu review manual.
Tool ini juga tidak membuktikan eksploitasi — ia menunjukkan **refleksi yang tidak
ter-encode di konteks yang bisa diputus**, yang harus kamu konfirmasi di browser.

Catatan soal `--cookie`: scanner ikut crawl halaman yang bisa diakses dengan cookie itu,
tapi ia **tidak** login otomatis (tidak mengisi form login). Ambil cookie dari browser
(DevTools → Application → Cookies) setelah login manual. Stored XSS di area login baru
terlihat kalau cookie-nya memang valid.

Cookie bisa dikasih lewat tiga cara, urutan prioritasnya:

```bash
# 1. argumen (paling cepat, tapi tercatat di shell history)
xsscan -d domain.com --authorized --cookie 'session=abc; csrftoken=xyz'

# 2. file — aman dari history, cocok untuk cookie panjang
printf 'session=abc; csrftoken=xyz\n' > ~/.xs-cookie && chmod 600 ~/.xs-cookie
xsscan -d domain.com --authorized --cookie-file ~/.xs-cookie

# 2b. file hasil export browser/curl (format Netscape) juga langsung kebaca
curl -s -c ~/.xs-cookie https://domain.com/login   # setelah login manual
xsscan -d domain.com --authorized --cookie-file ~/.xs-cookie

# 3. environment variable (paling aman untuk CI/script)
XSSCAN_COOKIE='session=abc' xsscan -d domain.com --authorized
XSSCAN_COOKIE_FILE=~/.xs-cookie xsscan -d domain.com --authorized
```

Prioritas: `--cookie` > `--cookie-file`/`$XSSCAN_COOKIE_FILE` > `$XSSCAN_COOKIE`.
Nilai cookie **tidak pernah** dicetak ke layar atau ke laporan JSON; tool hanya
melaporkan jumlah pasangan dan dari mana asalnya. File yang tidak ada atau tidak berisi
`nama=nilai` langsung ditolak dengan exit 2 sebelum ada request dikirim.

## Uji tool-nya

```bash
./verify.sh            # SEMUA: deteksi (11 cek) + guardrail & kontrak (21 cek), exit 0/1
./selftest.sh          # hanya deteksi: nyalakan lab rentan lokal, scan, assert JSON
python3 lab/vuln_lab.py 8099   # jalankan lab manual untuk eksperimen
```

`verify.sh` adalah bukti yang bisa diulang kapan saja. Yang diperiksa:

- **deteksi** (lewat `selftest.sh`): reflected teks/atribut/POST, stored, DOM `innerHTML`,
  sink React `dangerouslySetInnerHTML`, refleksi header `Referer`, kontrol negatif `/safe`,
  area `/auth` tak terlihat tanpa cookie dan terbuka dengan `--cookie`
- **guardrail**: tanpa `--authorized` di non-TTY → exit 2; target mati → exit 2;
  `--header` salah format → exit 2; `robots.txt` `Disallow: /private` dipatuhi;
  cookie dari `--cookie-file` (teks & Netscape), `$XSSCAN_COOKIE`, `$XSSCAN_COOKIE_FILE`
  semuanya membuka `/auth`; prioritas `--cookie` menang; file hilang/kosong → exit 2;
  nilai cookie tidak pernah muncul di stdout
- **kontrak output**: exit code 1 saat ada temuan, semua field finding lengkap
  (`kind/severity/method/url/param/context/detail/evidence/line/hint`), finding DOM
  selalu punya nomor baris + perintah `curl | sed -n`, tidak ada duplikat, dan flag
  `--no-dom/--no-stored/--no-header-tests` benar-benar mematikan bagiannya
- **batch runner**: `scan.sh --quick` menghasilkan `summary.txt` + JSON per run, dan
  saat target mati dia berhenti dengan exit 2 sambil mencetak perintah manual

`lab/vuln_lab.py` hanya listen di 127.0.0.1 dan sengaja rentan — jangan di-deploy.

Selftest memverifikasi 6 hal: 4 vektor terdeteksi (reflected teks, reflected atribut,
reflected POST, stored, DOM) dan kontrol negatif `/safe` yang ter-escape tidak dilaporkan.

## Etika

Pakai hanya pada aset milikmu. Menjalankan ini ke situs orang tanpa izin bisa melanggar
hukum (UU ITE di Indonesia, CFAA di AS, dst.) dan ToS penyedia hosting.
