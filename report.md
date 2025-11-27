# Laporan Praktik 2 — Implementasi Kriptografi Simetris dan Asimetris

## Tujuan

1. Mengimplementasikan enkripsi dan dekripsi menggunakan algoritma AES (simetris) dan RSA (asimetris).
2. Membandingkan ukuran ciphertext dan waktu proses antara AES dan RSA.

## Alat

- Python 3 + modul `pycryptodome`

## Cara Menjalankan Program

1. Install dependency: `pip install -r requirements.txt`
2. Jalankan: `python encrypt_compare.py`
3. Masukkan teks rahasia saat diminta.
4. Buka folder `enc_results` untuk melihat `results.json` dan file ciphertext.

## Penjelasan Singkat Algoritma

### AES (Advanced Encryption Standard)

- AES adalah cipher blok simetris.
- Pada implementasi ini digunakan AES-GCM (Galois/Counter Mode) yang memberikan enkripsi serta autentikasi integritas (tag).
- Kelebihan: cepat, cocok untuk data besar, output relatif kecil (ciphertext ≈ plaintext + nonce + tag).

### RSA (Rivest–Shamir–Adleman)

- RSA adalah skema kriptografi asimetris (public/private key).
- RSA biasa digunakan untuk enkripsi pesan kecil atau untuk mengenkripsi kunci simetris (hybrid encryption).
- RSA langsung tidak cocok untuk teks panjang karena batas ukuran blok (tergantung ukuran kunci dan padding). Oleh karena itu program memakai:
  - Direct RSA jika pesan cukup kecil.
  - Hybrid RSA+AES: pesan dienkripsi dengan AES, dan kunci AES dienkripsi dengan RSA.

## Screenshot Hasil Eksekusi

- Ambil screenshot dari terminal setelah menjalankan `encrypt_compare.py`.
- Sertakan `enc_results/results.json` sebagai screenshot atau lampiran.

## Hasil Percobaan (example placeholder)

- Plaintext: "Ini adalah contoh teks rahasia untuk pengujian."
- AES ciphertext bytes: ...
- RSA ciphertext bytes (direct/hybrid): ...
- AES encryption time: ... ms
- RSA encryption time: ... ms

> Gantilah nilai-nilai di atas setelah menjalankan skrip dan mengambil hasil aktual dari `enc_results/results.json`.

## Analisis Efisiensi

- Ukuran ciphertext:

  - AES: ciphertext hampir sama besar dengan plaintext (ditambah nonce/tag). Untuk data besar, overhead relatif kecil.
  - RSA (direct): ciphertext biasanya sama besar dengan ukuran modulus (penuh), sehingga untuk pesan yang lebih panjang ukuran menjadi tidak praktis.
  - RSA (hybrid): total ukuran = RSA(kunci AES) + AES(ciphertext). RSA(kunci AES) memberi overhead tetap ~kunci modulus (mis. 256 bytes for 2048-bit RSA).

- Waktu pemrosesan:
  - AES jauh lebih cepat untuk enkripsi/dekripsi data besar.
  - RSA enkripsi/dekripsi lebih lambat dan intensif komputasi, terutama dekripsi; biasanya digunakan untuk mengenkripsi kunci simetris.

## Kesimpulan

- Gunakan AES (mode aman seperti GCM) untuk enkripsi data berukuran besar karena cepat dan efisien.
- Gunakan RSA untuk distribusi kunci (atau tanda tangan) — praktik umum adalah hybrid encryption: AES untuk data, RSA untuk mengamankan kunci AES.

## Lampiran

- `enc_results/results.json` (output aktual)
- Screenshots terminal
