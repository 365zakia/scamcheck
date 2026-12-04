# ScamCheck

ScamCheck adalah **Web-Based Phishing and Digital Scam Detection System** untuk tugas akhir mata kuliah Ethical Hacking. Aplikasi ini dirancang untuk menganalisis URL, email, dan pesan mencurigakan menggunakan pendekatan *multi-layer detection* dan *risk scoring*.

> **Catatan penting:** AI pada ScamCheck hanya digunakan sebagai pendukung penjelasan hasil deteksi dan rekomendasi. AI **bukan** mesin deteksi utama.

## Status Proyek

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

## Tech Stack

- **Backend:** Python, Flask
- **Frontend:** HTML, CSS, JavaScript
- **Database:** SQLite
- **Detection utilities:** Python Regex, tldextract, RapidFuzz
- **AI API:** Integrasi pada tahap berikutnya (pendukung penjelasan/rekomendasi)
- **Report:** ReportLab (PDF report)

## Identitas Desain

Tema: *dark cybersecurity* dengan kombinasi **pink** dan **hijau**.

- Background: `#111111`
- Card: `#202020`
- Pink: `#F078AC`
- Green: `#65D99A`
- Text: `#F5F5F5`
- Secondary text: `#A5A5A5`

> Jangan menggunakan biru atau ungu sebagai aksen. Semua halaman harus konsisten.

## Struktur Proyek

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
