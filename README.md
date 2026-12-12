# xsscan

Scanner XSS untuk sistem **milikmu sendiri** atau target yang kamu punya izin tertulis
mengujinya. Non-destruktif: hanya menanam penanda teks + karakter pembatas, tidak
mengeksekusi JavaScript, tidak mencuri cookie, tidak menyentuh data selain satu probe
pada form (bisa dimatikan).

## Pasang

```bash
ln -sf /root/xsscan/xsscan.py /root/.local/bin/xsscan
```

Tidak butuh dependensi — Python 3.10+ stdlib saja.

## Pakai

```bash
xsscan -d domain.com          # sesederhana ini; akan minta konfirmasi otorisasi
xsscan -d https://domain.com --json laporan.json
xsscan -d 127.0.0.1:8099 --authorized --no-stored
xsscan -d domain.com --depth 3 --max-pages 60 --delay 0.5
```

Di skrip/CI (tanpa TTY) flag `--authorized` wajib. Tanpa itu tool menolak jalan.

| Flag | Arti |
| --- | --- |
| `-d, --domain` | target: `domain.com`, `host:port`, atau URL penuh |
| `--authorized` | konfirmasi izin (wajib di mode non-interaktif) |
| `--depth` | kedalaman crawl (default 2) |
| `--max-pages` / `--max-requests` | batas crawl / request (default 25 / 250) |
| `--delay` | jeda antar request, detik (default 0.25) |
| `--no-forms` / `--no-stored` / `--no-dom` | matikan pengujian form / submit probe / analisis DOM |
| `--json PATH` | simpan laporan JSON |

Exit code: `0` bersih, `1` ada temuan HIGH/MEDIUM (enak untuk CI), `2` gagal/otorisasi ditolak.

## Yang dideteksi

| Jenis | Cara deteksi |
| --- | --- |
| Reflected (GET & form) | penanda unik dipantulkan; karakter `" ' < >` dicek mentah/ter-encode |
| Attribute breakout | konteks atribut ber-quote / tanpa quote |
| JS string injection | refleksi di dalam blok `<script>` |
| Stored candidate | submit probe lalu GET ulang; kalau masih muncul → tersimpan |
| DOM-based (indikasi) | analisis statis: `location.hash/search` + `innerHTML`/`document.write`/`eval` di script yang sama |

Klasifikasi konteks memakai posisi token di HTML asli, jadi laporan menyebut **kenapa**
sebuah titik bahaya (mis. "quote mentah lolos: atribut bisa ditutup lalu disisipi event handler"),
bukan cuma "reflected".

## Batas kejujuran

Scanner otomatis tidak menangkap semuanya: blind XSS (butuh admin panel), mXSS,
XSS lewat header/JSON/WebSocket, dan bug logika aplikasi tetap perlu review manual.
Tool ini juga tidak membuktikan eksploitasi — ia menunjukkan **refleksi yang tidak
ter-encode di konteks yang bisa diputus**, yang harus kamu konfirmasi di browser.

## Uji tool-nya

```bash
./selftest.sh          # nyalakan lab rentan lokal, scan, cek hasilnya
python3 lab/vuln_lab.py 8099   # jalankan lab manual untuk eksperimen
```

`lab/vuln_lab.py` hanya listen di 127.0.0.1 dan sengaja rentan — jangan di-deploy.

Selftest memverifikasi 6 hal: 4 vektor terdeteksi (reflected teks, reflected atribut,
reflected POST, stored, DOM) dan kontrol negatif `/safe` yang ter-escape tidak dilaporkan.

## Etika

Pakai hanya pada aset milikmu. Menjalankan ini ke situs orang tanpa izin bisa melanggar
hukum (UU ITE di Indonesia, CFAA di AS, dst.) dan ToS penyedia hosting.
