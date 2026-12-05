"""Educational scam-intelligence reference content.

This module contains only static educational/reference material for the
Scam Intelligence page (categories, warning signs, prevention steps and
official sources). It contains **no scan data**: dashboard statistics,
scan history and reports come from the SQLite store, and the legacy dummy
helpers (``get_dashboard_data`` / ``get_history_data`` /
``build_sample_analysis``) were removed after verifying no route, template
or test still referenced them.
"""


def get_intelligence_data() -> dict:
    """Return static educational scam-intelligence content.

    This is educational/reference content only (not scan detection output).
    References point to official institutions relevant to each topic.
    """
    return {
        "mode": "reference",
        "page_notice": (
            "Konten edukasi ini bersifat referensi untuk membantu mengenali modus "
            "penipuan digital. Informasi ini bukan hasil deteksi otomatis terhadap "
            "input pengguna dan bukan penilaian scan."
        ),
        "reference_note": (
            "Sumber dicantumkan dari institusi resmi yang relevan. Selalu cek "
            "pembaruan terbaru langsung di situs resmi."
        ),
        "categories": [
            {
                "id": "perbankan-palsu",
                "name": "Perbankan Palsu",
                "icon": "bank",
                "risk": "High",
                "summary": "Penipuan yang mengatasnamakan bank untuk mencuri data sensitif atau mengarahkan korban ke situs/aplikasi palsu.",
                "example": "Contoh edukasi (sintetis): \"Halo, ini CS Bank. Akun Anda akan diblokir dalam 30 menit. Klik tautan ini untuk verifikasi data.\" Pesan seperti ini menekan Anda agar cepat bertindak.",
                "indicators": [
                    "Mengaku dari bank lalu meminta OTP, PIN, password, atau CVV.",
                    "Membuat urgensi seperti akun akan diblokir atau transaksi mencurigakan.",
                    "Mengirim tautan domain mirip bank atau meminta instal aplikasi tidak resmi.",
                    "Meminta transfer ke rekening pribadi/atas nama perorangan."
                ],
                "warning_signs": [
                    "Anda diminta memberi kode rahasia lewat chat/telepon.",
                    "Pengirim menolak jika Anda ingin verifikasi lewat kanal resmi bank.",
                    "Ada ancaman waktu sangat singkat agar Anda panik."
                ],
                "prevention": "Jangan klik tautan mencurigakan. Hubungi bank melalui nomor/aplikasi resmi yang Anda cari sendiri. Bank resmi tidak meminta OTP, PIN, atau password.",
                "victim_steps": [
                    "Segera hubungi call center/kanal resmi bank untuk blokir akun/kartu.",
                    "Ubah password/PIN melalui aplikasi resmi dan amankan perangkat.",
                    "Simpan bukti (screenshot/chat/nomor pengirim) lalu laporkan ke IASC."
                ],
                "sources": [
                    {"label": "OJK - Portal Konsumen", "url": "https://www.ojk.go.id/"},
                    {"label": "IASC (Indonesia Anti-Scam Centre)", "url": "https://iasc.ojk.go.id/"}
                ],
            },
            {
                "id": "scam-pengiriman",
                "name": "Scam Pengiriman",
                "icon": "package",
                "risk": "Medium",
                "summary": "Pesan palsu tentang paket tertahan, gagal kirim, atau ongkir tambahan untuk memancing klik tautan atau pembayaran.",
                "example": "Contoh edukasi (sintetis): \"Paket Anda tertahan di gudang. Bayar biaya pengiriman tambahan lewat tautan berikut agar paket bisa dikirim hari ini.\"",
                "indicators": [
                    "Ada klaim paket tertahan/gagal kirim padahal Anda tidak merasa memesan.",
                    "Meminta biaya tambahan mendadak melalui tautan atau transfer.",
                    "Tautan pelacakan tidak mengarah ke situs/aplikasi resmi ekspedisi.",
                    "Bahasa pesan mendesak dan tidak menyebut detail pesanan yang jelas."
                ],
                "warning_signs": [
                    "Link memakai domain aneh atau pemendek tanpa konteks resmi.",
                    "Diminta data pribadi/kartu pembayaran untuk \"verifikasi pengiriman\".",
                    "Pengirim menekan Anda untuk bayar segera."
                ],
                "prevention": "Cek nomor resi hanya di aplikasi/website resmi ekspedisi. Jangan bayar ongkir tambahan lewat tautan dari chat acak.",
                "victim_steps": [
                    "Jangan bayar/lanjutkan transfer dan hentikan kontak dengan pengirim.",
                    "Jika sudah klik tautan atau isi data, amankan akun terkait dan ganti password.",
                    "Laporkan bukti ke ekspedisi resmi dan IASC bila ada kerugian/percobaan penipuan."
                ],
                "sources": [
                    {"label": "IASC (Indonesia Anti-Scam Centre)", "url": "https://iasc.ojk.go.id/"},
                    {"label": "Komdigi - Informasi Publik/Keamanan Digital", "url": "https://www.komdigi.go.id/"}
                ],
            },
            {
                "id": "scam-ewallet",
                "name": "Scam E-Wallet",
                "icon": "wallet",
                "risk": "High",
                "summary": "Penipuan mengatasnamakan e-wallet, promo saldo, atau customer service palsu untuk mengambil OTP/kode verifikasi.",
                "example": "Contoh edukasi (sintetis): \"Selamat! Anda dapat saldo promo. Untuk aktivasi, kirimkan kode OTP yang masuk ke WhatsApp/SMS Anda.\"",
                "indicators": [
                    "Promo saldo/cashback besar yang tidak realistis.",
                    "Meminta OTP, kode verifikasi, PIN, atau akses akun e-wallet.",
                    "Akun mengaku CS e-wallet tapi menghubungi dari nomor pribadi.",
                    "Mengarahkan ke tautan/login palsu di luar aplikasi resmi."
                ],
                "warning_signs": [
                    "Ada permintaan kode OTP dengan alasan apa pun.",
                    "Diminta instal aplikasi remote/control atau file APK tidak resmi.",
                    "Tautan tidak sesuai domain resmi layanan."
                ],
                "prevention": "Jangan bagikan OTP/kode verifikasi. Cek promo dan hubungi bantuan hanya lewat aplikasi/website resmi e-wallet.",
                "victim_steps": [
                    "Ganti PIN/password dan logout semua sesi di aplikasi resmi.",
                    "Hubungi customer service resmi e-wallet untuk amankan akun dan transaksi.",
                    "Laporkan ke IASC dan simpan bukti percakapan/transaksi."
                ],
                "sources": [
                    {"label": "Bank Indonesia - Perlindungan Konsumen", "url": "https://www.bi.go.id/"},
                    {"label": "IASC (Indonesia Anti-Scam Centre)", "url": "https://iasc.ojk.go.id/"}
                ],
            },
            {
                "id": "lowongan-kerja-palsu",
                "name": "Lowongan Kerja Palsu",
                "icon": "briefcase",
                "risk": "Medium",
                "summary": "Lowongan kerja palsu yang menjanjikan gaji tinggi tetapi meminta biaya, data pribadi berlebihan, atau tindakan mencurigakan.",
                "example": "Contoh edukasi (sintetis): \"Anda lolos seleksi administrasi. Untuk lanjut interview, bayar biaya reservasi/seragam sebesar Rp... hari ini.\"",
                "indicators": [
                    "Meminta biaya pendaftaran, admin, seragam, atau reservasi.",
                    "Proses rekrutmen terlalu cepat tanpa seleksi yang wajar.",
                    "Menggunakan email/domain tidak resmi atau akun media sosial tidak jelas.",
                    "Menjanjikan gaji sangat tinggi untuk pekerjaan sangat mudah."
                ],
                "warning_signs": [
                    "Komunikasi hanya lewat chat pribadi tanpa kontak perusahaan resmi.",
                    "Diminta data pribadi sensitif (KTP/foto selfie) terlalu awal tanpa kejelasan.",
                    "Ada tekanan transfer uang sebelum kontrak/kejelasan kerja."
                ],
                "prevention": "Verifikasi lowongan di situs/kanal resmi perusahaan. Perusahaan yang sah tidak meminta biaya rekrutmen.",
                "victim_steps": [
                    "Hentikan komunikasi dan jangan transfer biaya tambahan.",
                    "Jika sudah mengirim data pribadi, pantau akun penting dan amankan kata sandi.",
                    "Laporkan iklan/akun ke platform terkait dan laporkan ke IASC bila ada kerugian."
                ],
                "sources": [
                    {"label": "Komdigi - Literasi/Keamanan Digital", "url": "https://www.komdigi.go.id/"},
                    {"label": "IASC (Indonesia Anti-Scam Centre)", "url": "https://iasc.ojk.go.id/"}
                ],
            },
            {
                "id": "scam-hadiah",
                "name": "Scam Hadiah",
                "icon": "gift",
                "risk": "Medium",
                "summary": "Klaim hadiah/undian palsu untuk memancing korban mengisi data, membayar biaya, atau membuka tautan berbahaya.",
                "example": "Contoh edukasi (sintetis): \"Nomor Anda terpilih menang undian. Klaim hadiah sekarang dengan bayar biaya administrasi melalui tautan ini.\"",
                "indicators": [
                    "Mengaku menang hadiah/undian padahal tidak pernah ikut.",
                    "Diminta bayar biaya admin/pajak sebelum hadiah diterima.",
                    "Mengarahkan ke tautan pendek/tautan asing untuk klaim hadiah.",
                    "Meminta data pribadi atau kode verifikasi."
                ],
                "warning_signs": [
                    "Iming-iming hadiah besar dengan syarat tidak jelas.",
                    "Ada batas waktu singkat agar Anda segera klik/bayar.",
                    "Pengirim tidak bisa menunjukkan sumber resmi program."
                ],
                "prevention": "Cek info hadiah/undian ke kanal resmi penyelenggara. Jangan bayar biaya klaim dan jangan klik tautan tidak terpercaya.",
                "victim_steps": [
                    "Jangan lanjutkan pembayaran atau pemberian data.",
                    "Jika sudah klik/isi data, ubah password akun terkait dan cek aktivitas mencurigakan.",
                    "Simpan bukti dan laporkan ke penyelenggara resmi serta IASC."
                ],
                "sources": [
                    {"label": "OJK - Edukasi Konsumen", "url": "https://www.ojk.go.id/"},
                    {"label": "IASC (Indonesia Anti-Scam Centre)", "url": "https://iasc.ojk.go.id/"}
                ],
            },
            {
                "id": "penyamaran-instansi-pemerintah",
                "name": "Penyamaran Instansi Pemerintah",
                "icon": "shield",
                "risk": "High",
                "summary": "Penipuan yang mengatasnamakan instansi pemerintah untuk menekan korban dengan ancaman denda, hukum, atau pemblokiran palsu.",
                "example": "Contoh edukasi (sintetis): \"Anda terdeteksi melanggar aturan dan akan dikenakan denda. Segera bayar melalui tautan ini agar perkara tidak diproses.\"",
                "indicators": [
                    "Mengaku dari instansi pemerintah dan menyebut ancaman hukum/denda mendesak.",
                    "Meminta transfer, data pribadi, atau klik tautan verifikasi.",
                    "Mengirim dokumen/tautan yang tidak berasal dari domain resmi.",
                    "Menggunakan nada intimidasi agar korban tidak sempat mengecek."
                ],
                "warning_signs": [
                    "Tekanan untuk bertindak saat itu juga tanpa prosedur resmi jelas.",
                    "Kontak berasal dari nomor pribadi/media sosial tidak resmi.",
                    "Permintaan pembayaran ke rekening pribadi."
                ],
                "prevention": "Tenang dan verifikasi langsung ke kanal resmi instansi terkait. Jangan bereaksi pada ancaman mendesak dari pesan/telepon tidak dikenal.",
                "victim_steps": [
                    "Hentikan kontak dan jangan transfer dana atau kirim data.",
                    "Catat nomor/akun pengirim dan simpan bukti pesan.",
                    "Laporkan melalui kanal resmi instansi terkait dan IASC untuk pencegahan."
                ],
                "sources": [
                    {"label": "Komdigi - Kanal Resmi", "url": "https://www.komdigi.go.id/"},
                    {"label": "IASC (Indonesia Anti-Scam Centre)", "url": "https://iasc.ojk.go.id/"}
                ],
            },
        ],
    }
