# ScamCheck

ScamCheck adalah **Web-Based Phishing and Digital Scam Detection System** untuk tugas akhir mata kuliah Ethical Hacking. Aplikasi ini dirancang untuk menganalisis URL, email, dan pesan mencurigakan menggunakan pendekatan *multi-layer detection* dan *risk scoring*.

> **Catatan penting:** AI pada ScamCheck hanya digunakan sebagai pendukung penjelasan hasil deteksi dan rekomendasi. AI **bukan** mesin deteksi utama.

## Status Proyek

Tahap saat ini: **inisialisasi proyek**. Struktur dasar dan konfigurasi awal Flask telah disiapkan. Implementasi fitur deteksi, dashboard, integrasi AI, dan pelaporan belum dikembangkan pada tahap ini.

## Fitur yang Direncanakan

1. **Multi-Channel Scanner** - Analisis URL, Email, dan Message.
2. **Multi-Layer Threat Analysis** - Deteksi berlapis dengan risk scoring.
3. **Explainable Threat Intelligence** - Penjelasan hasil deteksi yang dapat dipahami pengguna.
4. **Indonesian Scam Recognition** - Pengenalan pola scam yang umum di Indonesia.
5. **Threat History & Security Intelligence Dashboard** - Riwayat analisis dan ringkasan keamanan.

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
4. Jalankan aplikasi (tahap inisialisasi):

   ```bash
   python run.py
   ```

## Batasan Tahap Inisialisasi

- Belum ada implementasi fitur deteksi.
- Belum ada data scan palsu atau hasil analisis contoh.
- Belum ada klaim fitur berjalan penuh.
- Integrasi AI dan pembuatan PDF report akan ditambahkan pada tahap pengembangan berikutnya.
