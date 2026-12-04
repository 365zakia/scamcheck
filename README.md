# ScamCheck

ScamCheck adalah **Web-Based Phishing and Digital Scam Detection System** untuk tugas akhir mata kuliah Ethical Hacking. Aplikasi ini menyediakan Threat Scanner URL berbasis aturan statis, Risk Score 0-100, dan hasil analisis yang dapat dijelaskan.

> **Status:** Threat Scanner URL sudah berjalan dengan Detection Engine statis. Kanal Email dan Pesan belum tersedia. Dashboard, Scan History, Scam Intelligence, dan Reports masih memakai data sampel/pratinjau.

## Status Proyek

<<<<<<< HEAD
Tahap saat ini: **Detection Engine berbasis aturan sudah aktif**. Halaman `/scanner` menganalisis URL, email, dan pesan secara statis, lalu menampilkan indikator, penjelasan per temuan, kategori risiko, skor, dan rekomendasi.

Dashboard, riwayat, intelligence, dan laporan **masih memakai data sampel** dan diberi label agar tidak disalahartikan sebagai hasil deteksi nyata. Riwayat pemindaian belum disimpan ke database dan integrasi AI belum aktif.

## Fitur

1. **Multi-Channel Scanner** - Analisis URL, Email, dan Pesan.
2. **Rule-Based Detection** - Modul terpisah untuk URL, email, pesan, keyword kontekstual, social engineering, dan pola scam Indonesia.
3. **Explainable Risk Scoring** - Setiap temuan memiliki indikator dan penjelasan; skor bersifat indikatif, bukan kepastian.
4. **Indonesian Scam Recognition** - Pengenalan pola perbankan, e-wallet, pengiriman, lowongan kerja, hadiah, investasi, pinjaman, dan romance scam.
5. **Threat History & Security Intelligence Dashboard** - Tampilan masih berbasis data sampel sampai penyimpanan hasil nyata diimplementasikan.

## Detection Engine

Modul berada di `app/detection/`:

- `url_analysis.py` - pemeriksaan domain, IP/internal host, lookalike brand, shortener, TLD, path sensitif, file berisiko, dan obfuscation URL.
- `email_analysis.py` - header pengirim/Reply-To, authentication failure, ketidaksesuaian teks tautan, form password, dan lampiran berisiko.
- `message_analysis.py` - nomor rekening/telepon, tautan dengan ajakan bertindak, serta format pesan yang menekan.
- `suspicious_keywords.py` - aturan kata kunci yang mensyaratkan konteks, bukan satu kata kunci tunggal.
- `social_engineering.py` - klaim otoritas, urgensi, ancaman, kerahasiaan, akses jarak jauh, dan janji berlebihan.
- `indonesian_patterns.py` - kombinasi brand/scenario dengan permintaan kredensial, pembayaran, verifikasi, atau tautan.
- `risk_scoring.py` - skor indikatif Low `0-19`, Medium `20-59`, High `60-100`.
- `engine.py` - orkestrasi, deduplikasi temuan, validasi input, dan penyusunan hasil.

Pengamanan desain:

- Analisis **statis**: tidak ada request jaringan, DNS lookup, pembukaan URL, atau pengunduhan lampiran.
- URL dengan alamat privat/loopback/link-local dilaporkan tanpa pernah dihubungi.
- Kredensial di URL dan nomor rekening tidak ditampilkan penuh pada evidence.
- Peringatan sah seperti "jangan bagikan OTP" tidak diperlakukan sebagai permintaan kredensial.
- Skor per kategori dibatasi oleh bobot tertinggi agar aturan yang tumpang tindih tidak dihitung berkali-kali.

Menjalankan unit test:

```bash
python -m unittest discover -s tests -v
```
=======
### Sudah berjalan

- Validasi dan normalisasi URL tanpa mengunjungi alamat tersebut.
- Sembilan pemeriksaan statis: sintaks URL, IP hostname, karakter mencurigakan, kata kunci, subdomain, panjang URL, struktur menyesatkan, kemiripan domain, dan peniruan merek.
- Risk Score 0-100 dengan tiga tingkat: **Low (0-29)**, **Medium (30-59)**, dan **High (60-100)**.
- Pembatasan kontribusi per kelompok indikator agar indikator yang saling terkait tidak dihitung berulang.
- Halaman **Analysis Result** yang seluruhnya memakai data backend nyata.
- Penanganan hasil Low, Medium, High, URL bersih, input tidak valid, analisis gagal, dan kanal yang belum tersedia.
- Endpoint HTML `POST /scan` dan endpoint JSON `POST /api/scan`.
- Pengujian otomatis dengan pytest, termasuk pengujian integrasi Flask dan larangan akses jaringan.

### Belum tersedia / masih sampel

- Pemindaian Email dan Pesan (tab tetap tampil tetapi dinonaktifkan).
- Penyimpanan hasil scan ke database dan riwayat scan nyata.
- Dashboard, Scan History, Scam Intelligence, dan Reports masih memakai data sampel.
- Integrasi AI. AI tidak dipakai pada Threat Scanner URL dan tidak menjadi mesin deteksi.
- Pemeriksaan reputasi domain, sertifikat, atau isi halaman.

## Cara Kerja Deteksi

1. **Parsing dan validasi lokal.** Input dibatasi 2048 karakter, dinormalisasi, dan hanya menerima URL `http://` atau `https://`. URL tanpa skema ditambahkan `http://` untuk analisis.
2. **Sembilan pemeriksaan independen.** Setiap aturan menghasilkan nol atau lebih indikator dengan nama, status, bukti, penjelasan, severity, bobot, dan kontribusi skor.
3. **Group caps.** Bobot dijumlahkan per kelompok dengan batas: sintaks 6, jaringan/IP 24, leksikal 16, struktur 24, domain dan merek 30. Total maksimum 100.
4. **Klasifikasi risiko.** Skor 0-29 = Low, 30-59 = Medium, 60-100 = High.
5. **Tanpa akses jaringan.** ScamCheck tidak membuka URL, mengeksekusi konten, mengunduh berkas, atau memanggil layanan reputasi eksternal. `tldextract` dikonfigurasi memakai snapshot lokal.

Detail aturan, bobot, dan batasan ada di [`docs/detection-rules.md`](docs/detection-rules.md).

## Fitur Utama

1. **URL Threat Scanner** - Analisis URL statis dengan sembilan lapisan pemeriksaan.
2. **Explainable Result** - Setiap temuan menampilkan bukti, penjelasan, severity, dan kontribusi skor.
3. **Risk Scoring** - Skor 0-100 dengan Low/Medium/High dan rincian kontribusi per kelompok.
4. **Input Safety** - Input diperlakukan sebagai teks tidak tepercaya, dibatasi panjangnya, dan di-escape saat ditampilkan.
5. **JSON API** - Endpoint `POST /api/scan` untuk integrasi dan pengujian.
6. **Indonesian Scam Context** - Kata kunci dan daftar merek mencakup konteks layanan yang umum di Indonesia.
>>>>>>> 40c3f46 (test(detection): add unit tests and document detection rules)

## Tech Stack

- **Backend:** Python 3.12, Flask 3.x
- **Frontend:** HTML, CSS, JavaScript
- **Database:** SQLite (belum dipakai oleh alur scan URL)
- **Detection utilities:** Python Regex, tldextract, RapidFuzz
- **Report:** ReportLab (masih laporan sampel/pratinjau)
- **Testing:** pytest
- **AI:** Tidak digunakan pada tahap URL Scanner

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
2. Masukkan URL, misalnya `https://example.com/login`.
3. Klik **Analisis URL**.
4. Halaman **Analysis Result** menampilkan skor, tingkat risiko, indikator, bukti, penjelasan, rekomendasi, cakupan pemeriksaan, dan kontribusi skor per kelompok.

Tab **Email** dan **Pesan** tetap terlihat tetapi dinonaktifkan dengan label **Belum tersedia**.

### JSON API

```http
POST /api/scan
Content-Type: application/json

{
  "scan_type": "url",
  "url_input": "https://example.com/login"
}
```

Endpoint mengembalikan JSON dengan field utama:

- `analysis_status`: `completed`, `invalid`, `unavailable`, atau `error`
- `risk_score`, `risk_level`, `risk_class`, `risk_label`
- `indicators` dan `checks`
- `score_breakdown`
- `explanation` dan `recommendations`
- `error_code` dan `error_message` jika analisis tidak selesai

Status HTTP: `200` untuk hasil selesai, `400` untuk input tidak valid atau kanal yang belum tersedia, `500` untuk kegagalan internal.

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
- URL yang sudah dianalisis tidak disimpan ke database pada tahap ini.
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

<<<<<<< HEAD
```text
ScamCheck/
  app/
    __init__.py
    templates/
    static/
      css/
      js/
    routes/
    services/
    detection/
    database/
    utils/
  instance/
  tests/
  docs/
  config.py
  run.py
  requirements.txt
  .env.example
  .gitignore
  README.md
```

## Konfigurasi Awal

1. Buat virtual environment dan aktifkan.
2. Install dependensi:

   ```bash
   pip install -r requirements.txt
   ```

3. Salin `.env.example` menjadi `.env` dan sesuaikan nilai lokal.
4. Jalankan aplikasi:

   ```bash
   python run.py
   ```

## Batasan Saat Ini

- Detection Engine berbasis aturan dan bersifat indikatif; hasilnya bukan kepastian bahwa konten aman atau penipuan.
- Hasil scanner belum disimpan ke database. Dashboard, riwayat, intelligence, dan laporan masih memakai data sampel berlabel.
- Ekspor PDF masih berupa pratinjau laporan sampel, bukan laporan per pemindaian.
- Integrasi AI untuk penjelasan/rekomendasi belum diaktifkan.
- Deteksi bergantung pada aturan yang tersedia dan dapat melewatkan pola baru yang belum tercakup.
=======
AI tidak digunakan pada Threat Scanner URL. Seluruh keputusan deteksi dan skor berasal dari aturan statis yang dapat diaudit. Integrasi AI, jika ditambahkan pada tahap berikutnya, hanya boleh berperan sebagai pendukung penjelasan atau rekomendasi, bukan mesin deteksi utama.
>>>>>>> 40c3f46 (test(detection): add unit tests and document detection rules)
