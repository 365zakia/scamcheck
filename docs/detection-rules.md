# Aturan Deteksi dan Risk Scoring

Dokumen ini menjelaskan cara kerja Threat Scanner ScamCheck, seluruh aturan statis, pembobotan, batas kelompok, klasifikasi risiko, serta batasan yang perlu diketahui. Bagian 1-10 membahas engine URL statis; bagian 11 membahas engine multi-channel untuk Email dan Pesan.

## 1. Ruang Lingkup

Threat Scanner URL menganalisis **teks URL** secara lokal dan statis. Scanner:

- tidak membuka atau mengunjungi URL;
- tidak mengeksekusi HTML, JavaScript, atau berkas;
- tidak mengunduh berkas;
- tidak memanggil API reputasi, layanan pencarian, atau layanan eksternal lain;
- tidak memeriksa sertifikat TLS atau isi halaman.

`tldextract` dikonfigurasi dengan `suffix_list_urls=()` sehingga hanya memakai public suffix snapshot yang dibundel. Dataset merek juga disimpan lokal di `app/detection/brands.py`.

## 2. Pipeline Analisis

```text
Input
  -> validasi panjang, karakter kontrol, whitespace
  -> normalisasi NFKC
  -> parsing skema, hostname, port, path, query, fragment
  -> validasi hostname/IP dan IDN (Punycode)
  -> sembilan pemeriksaan independen
  -> pengelompokan temuan dan penerapan group caps
  -> Risk Score 0-100
  -> Low / Medium / High
  -> kontrak hasil untuk HTML dan JSON API
```

Input yang diterima adalah URL dengan skema `http://` atau `https://`. URL tanpa skema ditambahkan `http://` untuk analisis dan dicatat sebagai indikator `missing_scheme`. Panjang maksimum input adalah **2048 karakter**.

## 3. Daftar Aturan

Setiap temuan memiliki field:

- `key` dan `name`: identitas aturan dan nama yang ditampilkan;
- `group`: kelompok scoring;
- `weight`: bobot aturan sebelum group cap;
- `severity`: Low, Medium, atau High;
- `evidence`: bukti konkret dari URL;
- `explanation`: alasan indikator ini relevan;
- `contribution`: kontribusi akhir setelah group cap;
- `capped`: apakah kontribusi dibatasi oleh group cap;
- `status`: `detected` pada hasil layanan.

### 3.1 URL Syntax Analysis

Modul: `app/detection/checks/url_syntax.py`

| Key | Pemicu | Group | Weight |
|---|---|---|---|
| `missing_scheme` | Input tidak menuliskan `http://` atau `https://` | syntax | 4 |
| `unusual_port` | Port bukan 80, 443, 8080, atau 8443 | syntax | 4 |
| `trailing_dot` | Hostname diakhiri titik | syntax | 4 |
| `unknown_suffix` | Akhiran domain tidak ada di public suffix snapshot dan host bukan IP | syntax | 4 |

### 3.2 IP Address Detection

Modul: `app/detection/checks/ip_address.py`

| Key | Pemicu | Group | Weight |
|---|---|---|---|
| `ip_hostname` | Hostname adalah alamat IPv4 atau IPv6 | network | 24 |

Indikator ini menunjukkan URL tidak memakai nama domain. Alamat IP juga lazim pada jaringan internal, sehingga hasil tetap harus dibaca sebagai indikator, bukan kepastian.

### 3.3 Suspicious Character Detection

Modul: `app/detection/checks/suspicious_chars.py`

| Key | Pemicu | Group | Weight |
|---|---|---|---|
| `zero_width_characters` | URL mengandung karakter zero-width | lexical | 10 |
| `punycode_hostname` | Hostname memiliki label `xn--` | lexical | 8 |
| `mixed_scripts` | Hostname mencampur huruf Latin dengan Cyrillic atau Greek | lexical | 10 |
| `excessive_hyphens` | Hostname memiliki minimal 3 tanda hubung | lexical | 4 |
| `backslash_character` | URL mengandung karakter `\` | lexical | 6 |

Punycode tidak otomatis berbahaya karena dipakai oleh domain internasional yang sah. Indikator ini relevan untuk mendeteksi homograph atau peniruan visual.

### 3.4 Suspicious Keyword Detection

Modul: `app/detection/checks/suspicious_keywords.py`

Aturan memecah hostname, path, dan query menjadi token alfanumerik, lalu mencocokkan token dengan daftar kata kunci. Bobot adalah `min(12, 3 x jumlah kata kunci unik)`.

Kata kunci yang dipakai:

```text
login, signin, verify, verification, secure, account, update, password,
passwd, wallet, bonus, promo, hadiah, otp, block, suspend, confirm,
claim, refund, gift, free, urgent, verifikasi, konfirmasi, blokir,
menang, transfer, paket, resi, kurir, pajak, denda, admin, support
```

Group: `lexical`. Kata kunci yang sama juga lazim pada situs sah, sehingga aturan ini hanya memberi bobot ringan sampai sedang.

### 3.5 Excessive Subdomain Detection

Modul: `app/detection/checks/subdomains.py`

Aturan menghitung jumlah label subdomain berdasarkan registrable domain.

| Kondisi | Group | Weight |
|---|---|---|
| 3 atau 4 label subdomain | structure | 8 |
| 5 label subdomain atau lebih | structure | 14 |

Contoh: `a.b.c.example.com` memiliki tiga label subdomain (`a`, `b`, `c`). Aturan dilewati untuk hostname berupa IP.

### 3.6 URL Length Analysis

Modul: `app/detection/checks/url_length.py`

| Panjang URL | Group | Weight |
|---|---|---|
| 100-149 karakter | structure | 6 |
| 150-199 karakter | structure | 10 |
| 200 karakter atau lebih | structure | 14 |

Panjang dihitung dari input yang sudah di-trim. URL panjang juga umum pada layanan sah dan hanya merupakan indikator ringan.

### 3.7 Misleading URL Structure Detection

Modul: `app/detection/checks/misleading_structure.py`

| Key | Pemicu | Group | Weight |
|---|---|---|---|
| `userinfo_in_url` | URL memiliki bagian sebelum `@` | structure | 12 |
| `suspicious_tld` | TLD ada dalam daftar TLD yang sering disalahgunakan | structure | 6 |
| `deep_login_path` | Path memiliki minimal 2 segmen dan memuat token login/verify/account | structure | 4 |
| `double_extension` | Path berakhir dengan ekstensi ganda seperti `.pdf.exe` | structure | 8 |
| `encoded_path_separators` | Path atau query memuat `%2f`, `%5c`, `%00`, `%2e%2e`, `%40`, `%3a`, atau `%09` | structure | 4 |
| `double_slash_path` | Path mengandung `//` | structure | 4 |

Daftar TLD yang dipakai:

```text
zip, mov, top, xyz, tk, gq, cf, ml, ga, work, click, link, support,
live, rest, cam, monster, quest, buzz, icu, bar, sbs, cyou, cfd
```

Daftar ini bukan daftar TLD berbahaya. Banyak situs sah memakai TLD tersebut.

### 3.8 Domain Similarity Detection

Modul: `app/detection/checks/domain_similarity.py`

Aturan membandingkan label registrable domain dengan label pertama setiap domain resmi di dataset merek menggunakan RapidFuzz `fuzz.ratio`.

Aturan dilewati jika:

- hostname adalah IP;
- domain registrable persis sama dengan domain resmi;
- label target persis sama dengan label resmi (kasus tersebut ditangani aturan peniruan merek).

Kemiripan hanya dihitung jika:

- rasio minimal 80;
- selisih panjang label tidak melebihi `max(2, panjang label resmi // 2)`.

| Rasio | Group | Weight |
|---|---|---|
| 92 atau lebih | domain | 15 |
| 86-91 | domain | 10 |
| 80-85 | domain | 6 |

Contoh: `paypa1.com` dibandingkan dengan `paypal.com` menghasilkan indikator `domain_similarity` dengan bobot 6.

### 3.9 Brand Impersonation Detection

Modul: `app/detection/checks/brand_impersonation.py`

Aturan memeriksa setiap label hostname terhadap alias merek di dataset lokal.

| Kondisi | Group | Weight |
|---|---|---|
| Label sama persis dengan alias | domain | 30 |
| Alias muncul sebagai token yang dipisahkan tanda hubung | domain | 20 |
| Alias muncul sebagai substring (hanya alias minimal 5 karakter) | domain | 20 |

Aturan dilewati jika domain registrable persis sama dengan domain resmi merek. Contoh:

- `paypal.com` tidak ditandai;
- `paypal.com.evil.com` ditandai karena label `paypal` muncul, tetapi registrable domain-nya `evil.com`;
- `secure-paypal-login.example` dapat ditandai melalui token atau substring.

Domain layanan resmi yang label registrable-nya hanya *memuat* nama merek juga tercantum sebagai domain resmi, sehingga tidak terdeteksi sebagai peniruan merek: `googleapis.com` (Google APIs), `amazonaws.com` (AWS, termasuk `s3.amazonaws.com`), dan `microsoftonline.com` (Microsoft Online). Ini pengecualian per domain registrable — bukan wildcard — sehingga `googleapis.com.evil.com` dan `microsoftonline.com.evil.com` (registrable domain `evil.com`) tetap terdeteksi. Catatan: domain resmi tetap dapat disalahgunakan (misalnya bucket/tenant), jadi pengecualian ini hanya menonaktifkan aturan merek/kemiripan, bukan aturan lain.

## 4. Dataset Merek

Dataset berada di `app/detection/brands.py`. Dataset ini kecil, lokal, dan bukan basis data reputasi.

| Merek | Alias | Domain resmi |
|---|---|---|
| Bank BCA | bca, bankbca, klikbca | bca.co.id, klikbca.com |
| Bank Mandiri | mandiri, bankmandiri | bankmandiri.co.id, mandiri.co.id |
| Bank BRI | bri, bankbri | bri.co.id |
| Bank BNI | bni, bankbni | bni.co.id |
| CIMB Niaga | cimb, cimbniaga | cimbniaga.co.id |
| PermataBank | permata, permatabank | permatabank.com |
| GoPay | gopay | gopay.co.id |
| OVO | ovo | ovo.id |
| DANA | dana | dana.id |
| ShopeePay | shopeepay | shopeepay.co.id |
| LinkAja | linkaja | linkaja.id |
| Tokopedia | tokopedia | tokopedia.com |
| Shopee | shopee | shopee.co.id |
| Bukalapak | bukalapak | bukalapak.com |
| Lazada | lazada | lazada.co.id |
| JNE | jne | jne.co.id |
| J&T Express | jnt | jnt.co.id |
| SiCepat | sicepat | sicepat.com |
| AnterAja | anteraja | anteraja.id |
| PayPal | paypal | paypal.com |
| Google | google | google.com, googleapis.com |
| Microsoft | microsoft | microsoft.com, microsoftonline.com |
| Apple | apple | apple.com |
| Amazon | amazon | amazon.com, amazonaws.com |
| Facebook | facebook | facebook.com |
| Instagram | instagram | instagram.com |
| WhatsApp | whatsapp | whatsapp.com |
| Netflix | netflix | netflix.com |
| Kementerian Keuangan | kemenkeu | kemenkeu.go.id |
| Direktorat Jenderal Pajak | pajak, djp | pajak.go.id |
| BSSN | bssn | bssn.go.id |
| Kominfo | kominfo | kominfo.go.id |

## 5. Severity dan Group Caps

Severity tiap aturan mengikuti bobotnya:

| Bobot | Severity |
|---|---|
| 0 | Info |
| 1-9 | Low |
| 10-19 | Medium |
| 20 atau lebih | High |

Aturan peniruan merek selalu memakai severity High karena bobotnya 20 atau 30. Severity adalah tingkat keyakinan indikator, bukan tingkat risiko keseluruhan. Tingkat risiko keseluruhan ditentukan oleh total skor.

Untuk mencegah indikator yang saling terkait dihitung berulang, bobot diterapkan per kelompok dengan batas berikut:

| Group | Label UI | Cap |
|---|---|---|
| syntax | Sintaks URL | 6 |
| network | Jaringan/IP | 24 |
| lexical | Leksikal | 16 |
| structure | Struktur URL | 24 |
| domain | Domain dan merek | 30 |
| **Total** |  | **100** |

Dalam satu kelompok, aturan dengan bobot terbesar mendapat kapasitas lebih dulu. Jika kapasitas kelompok habis, kontribusi temuan berikutnya menjadi 0 dan ditandai `capped`. Jumlah seluruh kontribusi adalah Risk Score akhir, dengan nilai maksimum 100.

Contoh: `brand_impersonation` (30) dan `domain_similarity` (15) berada di group `domain` yang memiliki cap 30. Skor kelompok tetap 30, bukan 45.

## 6. Klasifikasi Risiko

| Skor | Level | Label UI | Class |
|---|---|---|---|
| 0-29 | Low | Rendah | `low` |
| 30-59 | Medium | Sedang | `medium` |
| 60-100 | High | Tinggi | `high` |

Batas ini berlaku sama untuk halaman HTML dan endpoint JSON. Skor di luar 0-100 akan di-clamp sebelum klasifikasi.

## 7. Contoh Hasil

Nilai berikut berasal dari engine saat ini dan dapat berubah jika aturan atau dataset diperbarui.

| URL | Skor | Level | Indikator utama |
|---|---|---|---|
| `https://www.example.com/` | 0 | Low | Tidak ada |
| `http://192.168.10.5/login/verify` | 34 | Medium | IP hostname, keyword, deep login path |
| `https://paypal.com.evil.com/login` | 33 | Medium | Brand impersonation, keyword |
| `https://paypa1.com/` | 6 | Low | Domain similarity |
| `http://paypal.com.a.b.c.evil.xyz/login/verify/account/update/bonus?otp=transfer` | 66 | High | Brand impersonation, subdomain, TLD, keyword, deep path |
| `https://www.googleapis.com/` | 0 | Low | Tidak ada (domain resmi Google APIs) |
| `https://s3.amazonaws.com/` | 0 | Low | Tidak ada (domain resmi AWS) |
| `https://login.microsoftonline.com/` | 3 | Low | Keyword `login` saja (bukan peniruan merek) |

## 8. Kontrak Hasil dan Status

Service layer `app/services/scan_service.py` mengubah output engine menjadi kontrak yang stabil untuk HTML dan JSON:

| `analysis_status` | Arti | HTTP |
|---|---|---|
| `completed` | Analisis selesai dan skor dihitung | 200 |
| `invalid` | Input bukan URL yang didukung | 400 |
| `unavailable` | Kanal tidak didukung pada kontrak endpoint tersebut | 400 |
| `error` | Kegagalan internal, tanpa skor | 500 |

Pada status `invalid`, `unavailable`, dan `error`, `risk_score` bernilai `null` dan tidak ada kesimpulan risiko yang dibuat.

URL yang ditampilkan pada hasil `completed` adalah URL ternormalisasi. Bagian userinfo/kredensial dihapus. Preview input yang tidak valid juga meredaksi bagian sebelum `@` agar password tidak tampil.

## 9. Batasan

- Analisis statis tidak dapat mengetahui isi halaman, perilaku JavaScript, sertifikat, atau reputasi server.
- Tidak ada pemeriksaan daftar hitam/putih, WHOIS, atau umur domain.
- Dataset merek kecil dan hanya mencakup sebagian layanan umum. Merek di luar dataset tidak dapat dideteksi melalui aturan peniruan merek.
- Kemiripan string dapat menghasilkan false positive pada domain sah yang kebetulan mirip merek.
- Kata kunci umum dapat menghasilkan false positive pada situs sah, sehingga bobotnya dibatasi.
- Domain internasional dapat memakai Punycode secara sah. Deteksi homograph berbasis pencampuran aksara tidak menangkap semua variasi visual.
- Aturan TLD hanya indikator ringan; TLD yang terdaftar tidak otomatis berbahaya.
- Hasil bukan jaminan keamanan dan harus diverifikasi melalui kanal resmi.
- Hasil pemindaian URL yang valid disimpan ke SQLite (Scan History) — objek hasil yang sama yang ditampilkan, tanpa analisis ulang. Tidak ada integrasi AI pada alur URL.

## 10. Pengujian

Jalankan seluruh suite:

```bash
python -m pytest -q
```

Pengujian mencakup:

- validasi dan normalisasi URL, termasuk URL tanpa skema, port, IPv4, IPv6, IDN, trailing dot, dan userinfo;
- penolakan input kosong, whitespace, karakter kontrol, skema tidak didukung, hostname tidak valid, dan URL terlalu panjang;
- setiap aturan deteksi, termasuk keyword, subdomain, IP, karakter mencurigakan, struktur, kemiripan domain, dan peniruan merek;
- group caps, batas skor 29/30/59/60, dan kontribusi yang tidak melebihi 100;
- integrasi Flask untuk halaman scanner, empty state, Low/Medium/High, input tidak valid, kanal yang belum tersedia, kegagalan internal, escaping, redaksi kredensial, dan endpoint JSON;
- larangan akses jaringan selama pengujian melalui fixture pytest.

## 11. Multi-Channel Email dan Message

### 11.1 Ruang Lingkup

Kanal **Email** dan **Pesan** memakai engine multi-kanal `app.detection.analyze()` dengan analisis statis:

- tidak membuka tautan, gambar, atau lampiran;
- email HTML diperlakukan sebagai teks dan di-escape saat ditampilkan;
- tidak ada panggilan ke layanan pihak ketiga;
- tautan di dalam konten diekstrak secara lokal.

### 11.2 Modul yang Dijalankan

| Modul | Fungsi |
|---|---|
| `email_analysis.py` | Header From/Reply-To/Subject, validasi alamat, domain pengirim lookalike, autentikasi SPF/DKIM/DMARC, ketidaksesuaian teks tautan, form password, lampiran berisiko |
| `message_analysis.py` | Nomor rekening/telepon, tautan kontak langsung, tautan + ajakan tindakan, format pesan, konteks pengirim/platform |
| `suspicious_keywords.py` | Aturan kata kunci yang mensyaratkan konteks (kredensial, pembayaran, hadiah, kurir, kerja, data pribadi) |
| `social_engineering.py` | Urgensi, ancaman, kerahasiaan, klaim otoritas, akses jarak jauh, janji berlebihan |
| `indonesian_patterns.py` | Skenario bank, e-wallet, kurir, pemerintah, hadiah, investasi, pinjaman, romance |
| `embedded_urls.py` | Ekstraksi tautan → URL Parser → analisis URL statis |

### 11.3 Penggunaan Ulang URL Parser

- Tautan yang ditemukan di email/pesan divalidasi dengan `url_parser.parse_url()` lalu dianalisis dengan `url_analysis.analyze_url()`.
- Domain pengirim email dianalisis dengan `parse_url()` lalu `checks.brand_impersonation` dan `checks.domain_similarity`.
- Kedua jalur tidak dijalankan pada URL yang sama, sehingga indikator tidak dihitung ganda.

Tautan yang tidak valid dilaporkan sebagai temuan informasi (`embed.invalid_url`, bobot 0, kategori `link`) dan **tidak** membatalkan penilaian email/pesan.

### 11.4 Risk Scoring Multi-Channel

| Skor | Level |
|---|---|
| 0-19 | Low |
| 20-59 | Medium |
| 60-100 | High |

Skor dihitung dari bobot tertinggi per kategori, ditambah bonus keberagaman bila ada beberapa kategori kuat. Satu indikator saja tidak dapat mencapai High.

> **Perbedaan ambang:** engine URL memakai Low 0-29, Medium 30-59, High 60-100. Engine multi-channel memakai Low 0-19, Medium 20-59, High 60-100. Skor dari kanal berbeda tidak dapat dibandingkan secara langsung.

### 11.5 Persetujuan Penyimpanan

- URL tetap disimpan otomatis seperti sebelumnya (dapat dibatalkan melalui checkbox).
- Email dan pesan **tidak** disimpan secara default.
- Penyimpanan hanya dilakukan bila pengguna mencentang **Simpan hasil ke Scan History**.
- Data tetap melewati `redact_sensitive()` sebelum ditulis ke database.
- Log aplikasi tidak mencatat isi email/pesan.

### 11.6 Kontrak API

`POST /api/scan` menerima `scan_type` `url`, `email`, atau `message`:

- URL: kontrak `scan_service` yang sudah ada, dengan `analysis_status` dan `engine`.
- Email/Pesan: hasil multi-kanal ditambah `analysis_status` (`completed`/`invalid`) dan `engine`.
- API tidak menyimpan hasil ke Scan History.

### 11.7 Batasan

- Tidak ada pemeriksaan reputasi pengirim, DNS, atau lampiran yang dieksekusi.
- Klaim identitas hanya diverifikasi dari teks, bukan dari sertifikat atau domain nyata.
- Analisis kontekstual dapat menghasilkan false positive/false negative.
- Hasil bukan jaminan bahwa email/pesan aman atau penipuan.

## 12. Konsistensi Hasil, Keamanan HTTP, dan PDF Aktual

### 12.1 Satu objek hasil untuk semua tampilan

Setiap pemindaian menghasilkan **satu** objek hasil. Objek yang sama dipakai untuk halaman hasil analisis, respons API, penyimpanan riwayat (`save_scan`), statistik dashboard, halaman detail riwayat, dan laporan PDF. Riwayat URL tidak lagi menjalankan engine kedua: `repository.save_scan()` menerima bentuk hasil `scan_service` (`analysis_status=completed`, `indicators`, `score_breakdown`) dan memetakannya ke skema penyimpanan yang sama dengan hasil multi-kanal (skor, level, `findings`, `category_scores`, rekomendasi, dan `generated_at` dipertahankan). Sebelum perbaikan ini, URL contoh yang sama dapat tampil sebagai skor 66/High tetapi tersimpan sebagai 57/Medium.

### 12.2 Keamanan aplikasi

- CSRF Flask-WTF aktif untuk form `POST /scan` di semua konfigurasi (termasuk pengujian; klien tes mengambil token dari halaman scanner seperti browser). `POST /api/scan` dikecualikan secara terdesain karena stateless tanpa cookie autentikasi.
- Header: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, CSP `default-src 'self'` (dengan pengecualian terbatas untuk Google Fonts dan inline script/style yang memang dipakai template), dan HSTS hanya pada request HTTPS.
- `MAX_CONTENT_LENGTH` 64 KiB (413 bila terlampaui); batas panjang per kanal tetap berlaku (URL 2048, email/pesan 5000 karakter).
- Rate limiting in-process 30 request/menit/IP untuk endpoint pemindaian (429 setelah batas; penyimpanan memori proses tunggal).
- `SECRET_KEY` wajib dari environment pada mode production; debug tidak aktif di luar konfigurasi development yang eksplisit.

### 12.3 PDF berdasarkan hasil aktual

`GET /history/<scan_id>/report.pdf` membuat PDF dari record `get_scan()` yang sama dengan halaman detail riwayat: ID, jenis, waktu, skor, tingkat risiko, konten terpindai (tersensor), penjelasan, indikator (nama, severity, bukti, penjelasan), dan rekomendasi sesuai hasil analisis. Tidak ada data sampel pada PDF, halaman Laporan, Dashboard, maupun Riwayat. Fungsi generator PDF sampel lama telah dihapus setelah dipastikan tidak lagi direferensikan route/template/test mana pun. Karena aplikasi saat ini single-user lokal tanpa akun, belum ada pemeriksaan kepemilikan per pengguna; bila menjadi multi-user, otorisasi wajib ditambahkan sebelum akses riwayat/PDF.
