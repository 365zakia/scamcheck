# ScamCheck

ScamCheck adalah **Web-Based Phishing and Digital Scam Detection System** untuk tugas akhir mata kuliah Ethical Hacking. Aplikasi ini menyediakan Threat Scanner URL berbasis aturan statis, Risk Score 0-100, dan hasil analisis yang dapat dijelaskan.

> **Status:** Threat Scanner kini melayani URL, Email, dan Pesan dengan Detection Engine statis. Riwayat pemindaian Email/Pesan hanya disimpan bila pengguna menyetujuinya. Dashboard, Scam Intelligence, dan statistik ringkasan laporan masih memakai data sampel/pratinjau.

## Status Proyek

Tahap saat ini: **Detection Engine berbasis aturan sudah aktif**. Tersedia dua mesin statis yang saling melengkapi dalam `app/detection/`:

- **Multi-channel `analyze()`** (`app.detection.analyze`) — menganalisis URL, email, dan pesan secara statis dan menampilkan indikator, penjelasan per temuan, kategori risiko, skor, dan rekomendasi.
- **Static URL `analyze_url()`** (`app.detection.analyze_url`) — sembilan pemeriksaan URL berbasis aturan dengan Risk Score 0-100, penanganan input tidak valid, dan kontribusi per kelompok.

Pemindaian URL yang valid disimpan ke database SQLite lokal dengan data sensitif disamarkan (Scan History). Email dan pesan hanya disimpan jika pengguna memberikan persetujuan eksplisit. Dashboard, Scam Intelligence, dan statistik ringkasan laporan **masih memakai data sampel** berlabel. Ekspor PDF adalah pratinjau laporan sampel. Integrasi AI belum aktif; AI bukan mesin deteksi.

## Status Aktif

### Sudah berjalan

- Validasi dan normalisasi URL tanpa mengunjungi alamat tersebut.
- Multi-Channel Scanner pada `POST /scan` untuk URL, Email, dan Pesan. URL dirender dengan engine URL statis; Email dan Pesan dirender dengan `analyze()` multi-kanal. Email menerima alamat pengirim, subject, dan isi; pesan menerima platform, pengirim opsional, dan isi.
- Sembilan pemeriksaan URL statis pada engine URL: sintaks URL, IP hostname, karakter mencurigakan, kata kunci, subdomain, panjang URL, struktur menyesatkan, kemiripan domain, dan peniruan merek.
- Risk Score 0-100 dengan klasifikasi **Low**, **Medium**, dan **High** (multi-channel) atau Low/Medium/High pada engine URL statis.
- Pembatasan kontribusi per kelompok indikator agar indikator yang saling terkait tidak dihitung berulang.
- Halaman **Analysis Result** yang memakai data backend nyata (tidak ada data sampel palsu).
- Penanganan hasil Low/Medium/High, konten bersih, input tidak valid, dan analisis gagal.
- Endpoint HTML `POST /scan` dan endpoint JSON `POST /api/scan` untuk URL, Email, dan Pesan.
- Penyimpanan riwayat pemindaian nyata ke database SQLite + Scan History (`/history`) dengan pencarian, filter, paginasi, dan redaksi data sensitif. Penyimpanan Email/Pesan bersifat opt-in.
- Pengujian otomatis dengan pytest, termasuk pengujian integrasi Flask dan larangan akses jaringan.

### Masih sampel / belum tersedia

- Dashboard, Scam Intelligence, dan statistik ringkasan Reports masih memakai data sampel berlabel; riwayat Reports memakai data tersimpan.
- Ekspor PDF masih berupa pratinjau laporan sampel, bukan laporan per pemindaian.
- Integrasi AI. AI tidak dipakai pada Threat Scanner dan tidak menjadi mesin deteksi.
- Pemeriksaan reputasi domain, sertifikat TLS, atau isi halaman.

## Fitur

1. **Multi-Channel Scanner** - Analisis URL, email, dan pesan secara statis melalui satu halaman Threat Scanner dengan tab per kanal.
2. **Rule-Based Detection** - Modul terpisah untuk URL, email, pesan, keyword kontekstual, social engineering, dan pola scam Indonesia.
3. **Explainable Risk Scoring** - Setiap temuan memiliki indikator dan penjelasan; skor bersifat indikatif, bukan kepastian.
4. **Indonesian Scam Recognition** - Pengenalan pola perbankan, e-wallet, pengiriman, lowongan kerja, hadiah, investasi, pinjaman, dan romance scam.
5. **Scan History** - Riwayat pemindaian nyata di database SQLite; Email/Pesan hanya disimpan dengan persetujuan pengguna. Dashboard/intelligence/laporan tetap berlabel data sampel.
6. **Static URL Analysis (engine URL)** - Sembilan lapisan pemeriksaan dengan Risk Score 0-100, bukti, penjelasan, severity, kontribusi per kelompok.
7. **Input Safety** - Input diperlakukan sebagai teks tidak tepercaya, dibatasi panjangnya, dan di-escape saat ditampilkan.
8. **JSON API** - Endpoint `POST /api/scan` untuk integrasi dan pengujian.
9. **PDF Preview** - Ekspor laporan sampel/pratinjau menggunakan ReportLab.

## Detection Engine

Modul berada di `app/detection/`. Sebagian besar nama modul di bawah merujuk engine multi-kanal; engine URL statis menambahkan `url_parser.py`, `scoring.py`, `checks/`, dan `brands.py`, dan tetap memakai `Finding` yang sama.

- `url_analysis.py` - pemeriksaan domain, IP/internal host, lookalike brand, shortener, TLD, path sensitif, file berisiko, dan obfuscation URL.
- `email_analysis.py` - input terstruktur From/Subject/body, validasi pengirim, domain lookalike (checks), header Reply-To, authentication failure, ketidaksesuaian teks tautan, form password, dan lampiran berisiko.
- `message_analysis.py` - konteks pengirim/platform, nomor rekening/telepon, tautan kontak langsung, tautan dengan ajakan bertindak, serta format pesan yang menekan.
- `embedded_urls.py` - ekstraksi tautan dari email/pesan, validasi lewat URL Parser, lalu analisis URL statis tanpa membuka tautan.
- `suspicious_keywords.py` - aturan kata kunci yang mensyaratkan konteks, bukan satu kata kunci tunggal.
- `social_engineering.py` - klaim otoritas, urgensi, ancaman, kerahasiaan, akses jarak jauh, dan janji berlebihan.
- `indonesian_patterns.py` - kombinasi brand/scenario dengan permintaan kredensial, pembayaran, verifikasi, atau tautan.
- `risk_scoring.py` - skor multi-channel Low `0-19`, Medium `20-59`, High `60-100`. Engine URL memakai ambang terpisah Low `0-29`, Medium `30-59`, High `60-100`; skor dari kanal berbeda tidak dapat dibandingkan langsung.
- `engine.py` - orkestrasi, deduplikasi temuan, validasi input, dan penyusunan hasil; juga engine URL statis `analyze_url`.
- `url_parser.py` - parsing, validasi, normalisasi URL (hanya `http`/`https`, batas panjang, redaksi kredensial).
- `scoring.py` - group caps dan klasifikasi risiko untuk engine URL statis.
- `checks/` - sembilan modul aturan deteksi URL.
- `brands.py` - dataset merek lokal untuk peniruan merek dan kemiripan domain.

Pengamanan desain:

- Analisis **statis**: tidak ada request jaringan, DNS lookup, pembukaan URL, atau pengunduhan lampiran.
- URL dengan alamat privat/loopback/link-local dilaporkan tanpa pernah dihubungi.
- Kredensial di URL dan nomor rekening tidak ditampilkan penuh pada evidence.
- Peringatan sah seperti "jangan bagikan OTP" tidak diperlakukan sebagai permintaan kredensial.
- Skor per kategori dibatasi oleh bobot tertinggi agar aturan yang tumpang tindih tidak dihitung berkali-kali.

## Cara Kerja Deteksi (engine URL statis)

1. **Parsing dan validasi lokal.** Input dibatasi 2048 karakter, dinormalisasi, dan hanya menerima URL `http://` atau `https://`. URL tanpa skema ditambahkan `http://` untuk analisis.
2. **Sembilan pemeriksaan independen.** Setiap aturan menghasilkan nol atau lebih indikator dengan nama, status, bukti, penjelasan, severity, bobot, dan kontribusi skor.
3. **Group caps.** Bobot dijumlahkan per kelompok dengan batas: sintaks 6, jaringan/IP 24, leksikal 16, struktur 24, domain dan merek 30. Total maksimum 100.
4. **Klasifikasi risiko.** Skor 0-29 = Low, 30-59 = Medium, 60-100 = High.
5. **Tanpa akses jaringan.** ScamCheck tidak membuka URL, mengeksekusi konten, mengunduh berkas, atau memanggil layanan reputasi eksternal. `tldextract` dikonfigurasi memakai snapshot lokal.

Detail aturan, bobot, dan batasan ada di [`docs/detection-rules.md`](docs/detection-rules.md).

Menjalankan unit test:

```bash
python -m pytest -q
```

## Tech Stack

- **Backend:** Python 3.12, Flask 3.x
- **Frontend:** HTML, CSS, JavaScript
- **Database:** SQLite untuk riwayat pemindaian tersimpan (scan history)
- **Detection utilities:** Python Regex, tldextract, RapidFuzz
- **Report:** ReportLab (masih laporan sampel/pratinjau)
- **Testing:** pytest
- **AI:** Tidak digunakan pada Threat Scanner (URL, Email, Pesan)

## Struktur Proyek

```text
ScamCheck/
  app/
    __init__.py
    detection/
      engine.py             # Orkestrasi sembilan pemeriksaan
      url_parser.py         # Parsing, validasi, normalisasi URL
      scoring.py            # Group caps dan klasifikasi risiko
      models.py             # Struktur Finding
      brands.py             # Dataset merek lokal
      checks/               # Sembilan modul aturan deteksi
    routes/
      main.py               # Halaman dan endpoint scan
    services/
      scan_service.py       # Kontrak hasil scan untuk HTML/API
      sample_data.py        # Data sampel dashboard/history dll.
      report_service.py     # PDF laporan sampel
    templates/              # UI ScamCheck
    static/                 # CSS dan JavaScript
  tests/                    # Pengujian pytest
  docs/
    detection-rules.md      # Dokumentasi aturan dan batasan
  config.py
  run.py
  requirements.txt
  requirements-dev.txt
  .env.example
  README.md
```

## Instalasi

1. Buat dan aktifkan virtual environment.

   ```bash
   python -m venv venv
   # Windows
   venv\Scripts\activate
   # Linux/macOS
   source venv/bin/activate
   ```

2. Install dependensi aplikasi.

   ```bash
   pip install -r requirements.txt
   ```

3. Salin `.env.example` menjadi `.env` dan sesuaikan nilai lokal. Jangan commit kredensial asli.

4. Jalankan aplikasi.

   ```bash
   python run.py
   ```

5. Buka `http://127.0.0.1:5000`.

## Penggunaan

### Threat Scanner

1. Buka menu **Threat Scanner**.
2. Pilih tab **URL**, **Email**, atau **Pesan**.
   - URL: masukkan tautan, misalnya `https://example.com/login`.
   - Email: isi alamat pengirim, subject, dan/atau isi email.
   - Pesan: pilih platform (opsional), isi pengirim (opsional), dan isi pesan.
3. Centang **Simpan hasil ke Scan History** bila ingin menyimpan hasil. Untuk Email dan Pesan, penyimpanan hanya dilakukan dengan persetujuan ini.
4. Klik tombol analisis.
5. Halaman **Analysis Result** menampilkan skor, tingkat risiko, indikator, bukti, penjelasan, rekomendasi, dan kontribusi skor.

> Skor URL dan skor Email/Pesan memakai ambang berbeda. Jangan membandingkan skor antarkanal secara langsung.

### JSON API

```http
POST /api/scan
Content-Type: application/json

{
  "scan_type": "url",
  "url_input": "https://example.com/login"
}
```

Email dan pesan memakai endpoint yang sama:

```json
{
  "scan_type": "email",
  "email_sender": "Bank BCA <cs@bca-secure.example>",
  "email_subject": "Verifikasi akun",
  "email_input": "Kirim OTP Anda melalui tautan ini."
}
```

```json
{
  "scan_type": "message",
  "message_input": "Anda menang undian. Kirim OTP lalu transfer biaya admin.",
  "message_sender": "Hadiah Resmi",
  "message_platform": "WhatsApp"
}
```

Endpoint mengembalikan JSON dengan field utama:

- `analysis_status`: `completed`, `invalid`, `unavailable`, atau `error`
- `engine`: nama mesin analisis yang digunakan
- `risk_score`, `risk_level`, `risk_class`, `risk_label`
- `indicators` dan `checks` (URL) atau `findings` (Email/Pesan)
- `score_breakdown` (URL) atau `category_scores` (Email/Pesan)
- `explanation` dan `recommendations`
- `error_code` dan `error_message` jika analisis tidak selesai

Status HTTP: `200` untuk hasil selesai, `400` untuk input tidak valid atau kanal yang tidak didukung, `500` untuk kegagalan internal. API tidak menyimpan hasil ke Scan History.

## Pengujian

Install dependensi pengujian lalu jalankan seluruh suite:

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

Suite mencakup validasi URL normal, URL tanpa skema, IPv4/IPv6, URL kosong, URL tidak valid, karakter kontrol, keyword, subdomain, multiple indicators, kemiripan domain, peniruan merek, batas skor, group caps, error handling, escaping input, redaksi kredensial, integrasi Flask, dan larangan akses jaringan.

## Keamanan dan Batasan

- Analisis bersifat **statis**; URL tidak pernah dikunjungi atau dieksekusi.
- Tidak ada unduhan berkas dan tidak ada panggilan ke layanan eksternal.
- Tidak ada pemeriksaan reputasi domain, sertifikat TLS, atau isi halaman.
- Hasil dapat mengandung **false positive** atau **false negative** dan bukan jaminan bahwa URL aman atau berbahaya.
- Dataset merek bersifat kecil, lokal, dan harus direview manual. Dataset ini bukan basis data reputasi.
- Domain internasional dan teknik homograph dapat menghasilkan keterbatasan deteksi.
- Pemindaian URL yang valid disimpan ke database lokal dengan data sensitif disamarkan. Email dan pesan hanya disimpan bila pengguna menyetujuinya; tanpa persetujuan, isi mentah tidak ditulis ke database.
- Log aplikasi tidak mencatat isi email/pesan; hanya kesalahan teknis yang dicatat.
- Jangan memasukkan password, OTP, PIN, atau kredensial sensitif ke dalam formulir scanner.

## Identitas Desain

Tema: *dark cybersecurity* dengan kombinasi **pink** dan **hijau**.

- Background: `#111111`
- Card: `#202020`
- Pink: `#F078AC`
- Green: `#65D99A`
- Text: `#F5F5F5`
- Secondary text: `#A5A5A5`

> Jangan menggunakan biru atau ungu sebagai aksen. Semua halaman harus konsisten.

## Peran AI

AI tidak digunakan pada Threat Scanner. Seluruh keputusan deteksi dan skor berasal dari aturan statis yang dapat diaudit. Integrasi AI, jika ditambahkan pada tahap berikutnya, hanya boleh berperan sebagai pendukung penjelasan atau rekomendasi, bukan mesin deteksi utama.
