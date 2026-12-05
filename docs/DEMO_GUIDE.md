# Panduan Demo Video ScamCheck (3–5 Menit)

Panduan ini untuk merekam video demonstrasi YouTube berdurasi **3–5 menit**.
Total waktu skrip di bawah adalah ±4 menit 30 detik bila disampaikan dengan
tempo normal. Rekam layar aplikasi yang sedang berjalan (`python run.py`),
bukan slide statis, kecuali untuk bagian arsitektur/alur deteksi.

Persiapan sebelum merekam:

1. Jalankan aplikasi: `python run.py`, buka `http://127.0.0.1:5000`.
2. Siapkan data contoh di bawah (semuanya sudah ada di README §9) dalam
   catatan tempel-cepat, agar tidak mengetik ulang saat rekaman.
3. Kosongkan riwayat lama bila perlu (database lokal `instance/scamcheck.db`)
   supaya Dashboard/History mulai dari keadaan bersih.
4. Uji sekali alur lengkapnya sebelum merekam; jangan merekam saat
   redeploy/restart.

---

## 1. Introduction — ±0:30

Tampilkan Dashboard.

Contoh kalimat:

> “Halo, ini ScamCheck — sistem deteksi phishing dan penipuan digital berbasis
> aturan. Dengan satu aplikasi, pengguna dapat memeriksa URL mencurigakan,
> email, dan pesan secara lokal, tanpa tautan dibuka dan tanpa data dikirim
> ke layanan eksternal.”

## 2. Problem Statement — ±0:20

Tetap di Dashboard, arahkan kursor ke menu Scanner.

Contoh kalimat:

> “Penipuan digital biasanya datang sebagai tautan atau pesan yang meniru
> merek resmi, menciptakan urgensi, dan meminta OTP, PIN, atau transfer.
> Pengguna hanya punya beberapa detik untuk memutuskan — di situlah
> ScamCheck membantu memberi indikasi risiko yang dapat dijelaskan.”

## 3. System Architecture — ±0:30

Tampilkan diagram Mermaid di README §4 (render di GitHub/Mermaid), atau
jelaskan langsung dari struktur folder di editor.

Contoh kalimat:

> “Aplikasinya Flask dengan template server-rendered dan SQLite lokal.
> Ada tiga hal penting: satu objek hasil analisis menjadi sumber tunggal
> untuk halaman hasil, riwayat, dashboard, API, dan PDF; data sensitif
> disamarkan sebelum disimpan; dan seluruh analisis bersifat statis —
> URL tidak pernah dikunjungi.”

Poin yang wajib disebut: `scan_service` untuk URL, engine multi-channel
untuk email/pesan, `repository` SQLite, `report_service` untuk PDF.

## 4. URL Scanner Demonstration — ±0:45

Buka **Threat Scanner → tab URL**. Tunjukkan dua contoh:

1. `https://www.example.com/` → Low, skor 0.
2. `http://paypal.com.a.b.c.evil.xyz/login/verify/account/update/bonus?otp=transfer`
   → High, skor 66. Tunjukkan indikatornya (peniruan merek PayPal, subdomain
   berlebihan, kata kunci), penjelasan, dan rekomendasi.

Contoh kalimat:

> “Perhatikan: skor bukan sekadar angka. Setiap indikator punya bukti dan
> penjelasan, dan kontribusi skornya dibatasi per kelompok agar tidak
> terhitung ganda. Hasil yang sama inilah yang tersimpan ke riwayat.”

Opsional sebutkan perbaikan false positive bila ditanya: domain resmi
seperti `googleapis.com`, `s3.amazonaws.com`, dan
`login.microsoftonline.com` tidak lagi ditandai sebagai peniruan merek,
sedangkan `paypal.com.evil.com` tetap terdeteksi.

## 5. Email Scanner Demonstration — ±0:40

Tab **Email**. Isi:

- Pengirim: `Bank BCA <cs@bca-secure.example>`
- Subject: `Verifikasi akun`
- Isi: `Kirim OTP Anda melalui tautan ini.`

Centang **Simpan hasil ke Scan History** sebelum klik analisis (pensyaratan
persetujuan untuk email).

Contoh kalimat:

> “Untuk email, sistem memeriksa pengirim dan domainnya, klaim autentikasi,
> ketidaksesuaian teks tautan dengan tujuan sebenarnya, serta pola permintaan
> OTP dan urgensi. Email hanya disimpan bila pengguna menyetujuinya, dan
> data sensitif tetap disamarkan.”

Hasil aktual contoh ini: Medium (skor 45).

## 6. Message Scanner Demonstration — ±0:40

Tab **Pesan**, platform WhatsApp bila perlu. Isi pesan scam berbahasa
Indonesia, misalnya:

> “Selamat! Anda menang undian. Klik http://bit.ly/abc dan kirim OTP untuk
> klaim hadiah.”

Hasil aktual: High (skor 64).

Contoh kalimat:

> “Pesan memakai pola Indonesia: hadiah palsu, tautan pemendek, dan permintaan
> OTP. Tautan di dalamnya hanya dianalisis secara statis — tidak dibuka.
> Seperti email, penyimpanannya memerlukan persetujuan pengguna.”

Bandingkan sejenak dengan pesan normal (“Halo, rapat kita besok jam 10…”)
yang Low, bila waktu masih cukup.

## 7. Dashboard and Scan History — ±0:35

Klik **Riwayat**, buka detail salah satu scan URL, lalu **Dashboard**,
terakhir **Laporan → PDF** pada sebuah baris riwayat.

Contoh kalimat:

> “Dashboard menghitung statistik dari data SQLite aktual — bukan sampel.
> Skor yang tampil di riwayat sama persis dengan hasil analisisnya, dan
> tombol PDF mengunduh laporan yang dibuat dari hasil pemindaian yang
> sebenarnya: skor, risiko, waktu, indikator, dan rekomendasi yang sama.”

## 8. Testing Evidence — ±0:30

Tampilkan terminal: `python -m pytest -q`.

Contoh kalimat:

> “Pengujian otomatis mencakup tiga scanner, konsistensi hasil antara
> halaman hasil, riwayat, API, dan PDF, domain resmi versus domain
> tiruan, validasi input, CSRF, security headers, rate limiting, dan
> redaksi data sensitif. Saat ini seluruh suite lulus — jumlah pasti
> silakan lihat di README §9.”

Jangan mengklaim angka bila terminal menunjukkan angka lain; baca apa
adanya dari layar.

## 9. AI Implementation Clarification — ±0:25

Contoh kalimat:

> “Penting untuk diluruskan: ScamCheck tidak menggunakan AI atau LLM sebagai
> mesin deteksi. Seluruh skor berasal dari aturan statis yang dapat diaudit.
> AI mungkin membantu proses penulisan kode saat pengembangan, tetapi tidak
> menjadi bagian dari aplikasi yang berjalan.”

## 10. Limitations and Conclusion — ±0:30

Contoh kalimat:

> “ScamCheck punya keterbatasan: tidak memeriksa reputasi domain secara
> real-time, tidak membuka halaman web maupun lampiran, dan tetap dapat
> menghasilkan false positive maupun false negative. Karena itu hasil
> selalu harus diverifikasi melalui kanal resmi. Kesimpulannya, ScamCheck
> memberi pengguna indikasi awal yang cepat, lokal, dan dapat dijelaskan
> sebelum mereka memutuskan bertindak. Terima kasih.”

---

## Checklist sebelum unggah

- [ ] Durasi akhir 3:00–5:00, audio jelas, tidak ada kredensial/OTP asli di layar.
- [ ] Semua contoh yang ditampilkan adalah data sintetis/contoh publik.
- [ ] Video diunggah (unlisted/private sesuai ketentuan mata kuliah).
- [ ] Tautan YouTube ditempel di README §14 (jangan mengarang URL).
- [ ] Screenshot README §8 diambil dari aplikasi yang sama dengan video.
