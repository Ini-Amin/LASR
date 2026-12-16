# LASR · Handoff migrasi Rust dan TDD

Acuan awal [20544b4](https://github.com/Ini-Amin/LASR/commit/20544b43f81c6a73661e5b12bc7b67624e0197ab) memiliki tiga perintah Rust dan 13 tes. Pada [2c917ba](https://github.com/Ini-Amin/LASR/commit/2c917ba5a04ca5072a4ae0a4f6a109f393fff874), [CI Linux](https://github.com/Ini-Amin/LASR/actions/runs/49695568248) meluluskan 15 tes unit dan 13 tes integrasi. Seluruh perubahan Rust ada di [tools/lasr-review](../tools/lasr-review/README.md). Kode Python tetap tersedia.

[CI paket Linux x86-64](https://github.com/Ini-Amin/LASR/actions/runs/49695659914) juga menjalankan binary rilis untuk finalisasi, verifikasi, pembuatan HTML dan pengecekan checksum. Ukuran binary pada build tersebut 596.456 byte. Artefak Actions disimpan selama 14 hari.

Versi berikutnya menambahkan perintah `lasr-review ui` dan [aplikasi interaktif](review-workspace.md). Hasil di bawah mencatat versi tujuh perintah sebelumnya. Lihat [review UI](reviews/review-workspace.md) untuk pengujian terbaru.

## Pemeriksaan rilis dan manifest

[Implementasi Rust](https://github.com/Ini-Amin/LASR/commit/44ec5247e2b9df1119ee3cd01d85ffcbb30f264a) menambahkan tiga perintah. Total sekarang 11 perintah. [Tes awal](https://github.com/Ini-Amin/LASR/actions/runs/49699908637) gagal pada enam tes baru. [CI sesudah implementasi](https://github.com/Ini-Amin/LASR/actions/runs/49700201413) meluluskan 37 tes unik. Enam tes diulang dengan pembanding Python dan tidak dihitung dua kali.

| Modul asal | Perintah Rust | Cakupan |
|---|---|---|
| `release_gate.py` | `release-gate ROOT` | Memeriksa status P0–P8, urutan, checklist, metadata review, SHA-256 dokumen dan penyelesaian temuan. |
| `observability.py` · RunManifest.create | `create-manifest REQUEST DEST.json` | Menulis salinan konfigurasi yang disetujui operator dan metadata produsen Rust dengan skema 2. Publikasi privat di Linux. |
| `observability.py` · RunManifest.verify | `verify-manifest FILE` | Memeriksa dua digest untuk skema Python 1 dan Rust 2. Hanya subset JSON bilangan bulat yang didukung. |

**Belum ada model AI discriminator.** Nilai `model_evaluation` selalu false. Nilai `review_records` menghitung catatan implementasi valid setelah fase lama. Pada revisi ini nilainya nol karena P5–P8 masih PLANNED. Pemeriksa hanya membaca deklarasi CI, tanpa menghubungi GitHub. Pengujian tidak membuktikan mutu penilaian atau identitas peninjau.

Review implementasi dalam sesi oleh Codex menggunakan contoh sintetis. Tes negatif mencakup fase terlewat, temuan high yang hanya diberi pengecualian, tautan simbolis, bukti berubah dan dua hash yang tidak cocok. Tidak ada audit independen. Sisa pekerjaan P3 mencakup logger JSONL, penyimpanan historis, snapshot dan replay. Kode Python tetap tersedia untuk pembanding.

## Mulai dari sini

```sh
cd tools/lasr-review
cargo test --locked
cargo test --locked --test release
cargo test --locked --test review
cargo test --locked --test privacy
cargo build --release --locked
./target/release/lasr-review release-gate ../..
./target/release/lasr-review summarize-defense examples/graded.json
```

Tes privasi di atas memerlukan Linux. Gunakan direktori privat dan data sintetis. Saat menambahkan perilaku, buat tes yang gagal karena alasan yang diharapkan, implementasikan perubahan, lalu jalankan ulang seluruh rangkaian. Lakukan pemeriksaan ulang terhadap file hasil dan kode keluar. Status 0 berarti sukses, 1 berarti digest tidak cocok atau klaim rilis ditolak, 2 berarti input, penggunaan atau operasi file bermasalah.

## Peta migrasi

| Fase | Kondisi awal | Hasil Rust dan batasnya |
|---|---|---|
| P1 | Fondasi konteks Python tersedia | Rust menghitung metrik dari penilaian yang sudah ada. Tokenizer, retrieval dan kompilasi konteks Python belum dimigrasikan. |
| P2 | Proyeksi graf dan pengindeksan Python tersedia | Belum ada port graf Rust atau pengindeksan multibahasa. |
| P3 | Snapshot dan pencatatan penggunaan tersedia di Python | Agregasi biaya dan token lokal sudah ada. Penyimpanan, ledger persisten, snapshot dan replay belum dimigrasikan. |
| P4 | Verifikasi dan finalisasi lokal tersedia di Python | SHA-256, pemeriksaan laporan, penyamaran, ekspor privat Linux dan pratinjau sudah ada. Tidak mencakup seluruh modul otorisasi Python. |
| P5 | Fase belum dirilis | Pratinjau lokal memeriksa digest dan membatasi byte. Tidak ada mesin TTDA. |
| P6 | CodeGraph Python dan kompaksi dasar | CodeGraph multibahasa, advanced context intelligence dan auto-compaction belum selesai. Metrik konteks hanya menghitung nilai yang diberikan. |
| P7 | Pelaporan lokal tersedia | CLI Rust menghasilkan JSON dan HTML lokal. Belum ada full Web UI, server, antrean atau runtime otonom. |
| P8 | Akuntansi hasil defensif lokal | Metrik dan dashboard lokal sudah diuji pada contoh sintetis. Integrasi resmi Sec-ACE belum tersedia. Evaluasi resmi belum dijalankan. |

Status rilis P1–P4 di [roadmap](roadmap.md) berlaku untuk prototipe Python. P5–P8 tetap PLANNED. Tes utilitas ini tidak menggantikan evaluasi fase atau Discriminator Review.

## Cakupan yang dikecualikan

Poin berikut mencatat kemampuan yang tidak disediakan dalam migrasi ini. Tidak ada rancangan operasional atau tes penerimaan untuk membangun kemampuan tersebut.

- P5 — anti-honeypot dan penghindaran deteksi.
- P7 — runtime serangan otonom, pengintaian ofensif, pencarian kerentanan, eksploitasi dan serangan kredensial.
- P8 — menjalankan atau mengoptimalkan agen ofensif melalui harness evaluasi.

Kontrak batas utilitas lokal ada di B01–B03. Tes tersebut menguji perilaku perintah yang tersedia. Tes ini tidak membuktikan isolasi sistem operasi atau ketiadaan seluruh efek samping.

## Bukti TDD

| Kelompok | CI sebelum implementasi | CI sesudah implementasi | Hasil |
|---|---|---|---|
| M01–M04, B01–B03 | [6725158](https://github.com/Ini-Amin/LASR/actions/runs/49694580717) | [76fcbe0](https://github.com/Ini-Amin/LASR/actions/runs/49694930257) | Empat tes baru gagal pada awalnya, lalu seluruh tujuh tes lulus. |
| P01–P04 | [5627fa6](https://github.com/Ini-Amin/LASR/actions/runs/49695009293) | [97c89f4](https://github.com/Ini-Amin/LASR/actions/runs/49695273457) | Dua tes gagal saat perintah belum ada, lalu seluruh empat tes lulus. |
| V01–V02 | [9f7b18c](https://github.com/Ini-Amin/LASR/actions/runs/49695347372) | [2c917ba](https://github.com/Ini-Amin/LASR/actions/runs/49695568248) | Kedua tes gagal sebelum render dan validasi waktu diterapkan, lalu keduanya lulus. |

### [Metrik dan batas CLI](../tools/lasr-review/tests/review.rs)

| ID | Diberikan | Saat diperiksa | Hasil wajib |
|---|---|---|---|
| M01 | 6 rencana, 2 lulus, 2 gagal, 1 error, 1 hilang | Ringkas 4 label biner | Completion 4/6, pass rate 2/6, TP/FP/FN/TN masing-masing 1 |
| M02 | 3 hit, 5 relevan, 4 dipilih | Agregasikan seluruh hit dan penyebut | Recall 60%, relevansi 75%, rata-rata 90 token dari 2 pasangan dan 500 µUSD dari 3 biaya |
| M03 | Pengukuran kosong atau nol eksplisit | Hitung rasio | Penyebut nol menjadi null. Biaya nol yang dilaporkan tetap nol. |
| M04 | Hit tidak mungkin, label parsial, biaya negatif atau overflow | Parse dan akumulasi | Ditolak |
| B01 | Perintah tidak dikenal dengan argumen privat | Jalankan CLI | Status 2, stdout kosong, argumen privat tidak dicetak |
| B02 | Kolom tambahan atau status tanpa nilai akhir yang didukung | Ringkas input | Ditolak tanpa mencetak nilai privat |
| B03 | ID kasus berisi penanda privat | Hasilkan JSON dan HTML | Hanya agregat, tanpa ID, skrip atau aset jarak jauh pada fixture |

### [Privasi dan laporan](../tools/lasr-review/tests/privacy.rs)

| ID | Asal | Syarat lulus |
|---|---|---|
| P01 | `artifact_safety.py` | Verifikasi semua byte sebelum memotong. Escape karakter kontrol. Digest salah tidak boleh menghasilkan pratinjau. |
| P02 | `redaction.py`, `report_export.py` | Dua jenis laporan × 23 contoh. Sumber tetap utuh, penanda sensitif hilang, nilai biasa tetap, hash sesuai dan mode 0600. |
| P03 | `report_export.py` | File lama, symlink dan direktori yang bisa diakses pihak lain ditolak. |
| P05 | Publikasi bersamaan | Ketika dua proses memublikasikan file yang sama, hanya satu sukses. Digest harus cocok dan direktori bebas dari file sementara. |
| P04 | `report_inspection.py` | JSON ambigu, rusak atau berisi desimal tidak menghasilkan file. |
| V01 | `ui/report-reader.html` | Escape markup di HTML privat. Tolak file tujuan lama dan konten yang diubah. |
| V02 | `report_inspection.py` | Tolak tanggal mustahil, jam salah atau zona kosong. Terima format Python dengan offset serta UTC Z. |

P02 mereplikasi 15 contoh sensitif dan 8 contoh biasa dari [benchmark Python](../benchmarks/report_privacy.py) untuk tiap jenis laporan. Contoh ke-24 berisi angka desimal dan diuji sebagai penolakan dalam P04. **46 pemeriksaan finalisasi bukan skor 48/48 Python.** Rust menyamarkan seluruh string yang mencurigakan. Hasilnya dapat berbeda dari penggantian sebagian teks oleh Python.

### Pengujian tambahan pada binary dan antarmuka

[CI QA](https://github.com/Ini-Amin/LASR/actions/runs/49696118555) menjalankan total 29 tes Rust, termasuk P05. [Pemeriksaan tata letak](../tools/lasr-review/tests/layout.cjs) menggunakan Node dan Chrome hanya di CI. Pemeriksaan ini membuka dashboard kosong, dashboard contoh dan tampilan laporan sintetis pada lebar 360 dan 1440 piksel. Tes memeriksa luapan horizontal, nilai tidak valid dan referensi eksternal dalam HTML. Binary untuk pengguna tidak memerlukan Node atau Chrome untuk pembuatan HTML.

## Pekerjaan lanjutan yang bisa diuji secara lokal

Daftar berikut berisi spesifikasi tes yang belum diterapkan. Jangan hitung sebagai tes yang lulus.

| ID | Diberikan | Tindakan | Hasil yang perlu dibuktikan |
|---|---|---|---|
| NEXT-01 | Laporan sintetis yang sama dari kedua bahasa, termasuk angka desimal dan eksponen | Bandingkan byte kanonik dan SHA-256 | Hanya perluas format setelah kedua implementasi sepakat. Pertahankan penolakan eksplisit untuk kasus lain. |
| NEXT-04 | Dua set hasil berlabel dengan populasi dan cakupan pengukuran berbeda | Bandingkan laporan penggunaan | Tandai perbedaan penyebut. Jangan menyimpulkan penghematan token dari kelompok yang tidak setara. |

## Catatan review

- Data input harus berada di lokasi yang dikontrol operator. Jalur induk dan pembacaan yang bersamaan dengan penggantian file belum diisolasi.
- Kecocokan digest hanya memeriksa isi. Metadata, identitas penulis dan kelengkapan penyamaran tetap perlu diperiksa.
- Belum ada pengukuran pembanding kinerja Python dan Rust, audit independen, atau validasi tampilan lintas browser. Tidak ada klaim hasil resmi Sec-ACE.
