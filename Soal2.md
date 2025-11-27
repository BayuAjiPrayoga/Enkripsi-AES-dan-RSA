### Tujuan Proyek

Tujuan utama dari proyek ini adalah untuk mengimplementasikan dan membandingkan dua jenis algoritma kriptografi yang berbeda:

1.  **AES (Advanced Encryption Standard)**: Algoritma kriptografi **simetris**, di mana kunci yang sama digunakan untuk enkripsi dan dekripsi.
2.  **RSA (Rivest–Shamir–Adleman)**: Algoritma kriptografi **asimetris**, yang menggunakan sepasang kunci: *public key* untuk enkripsi dan *private key* untuk dekripsi.

Perbandingan difokuskan pada tiga aspek utama:
*   **Waktu Enkripsi**: Seberapa cepat setiap algoritma mengubah teks biasa (plaintext) menjadi teks sandi (ciphertext).
*   **Waktu Dekripsi**: Seberapa cepat setiap algoritma mengembalikan ciphertext menjadi plaintext.
*   **Ukuran Ciphertext**: Ukuran data setelah dienkripsi.

### Penjelasan Kode (`encrypt_compare.py`)

File ini berisi semua logika untuk melakukan enkripsi, dekripsi, dan perbandingan. Mari kita bedah fungsi-fungsi utamanya:

#### 1. Fungsi AES (`aes_gcm_encrypt` & `aes_gcm_decrypt`)
*   **`aes_gcm_encrypt(key, plaintext)`**:
    *   Fungsi ini mengenkripsi data menggunakan **AES mode GCM (Galois/Counter Mode)**. Mode GCM dipilih karena selain memberikan kerahasiaan, ia juga memberikan **autentikasi**, yang memastikan data tidak diubah selama transit.
    *   `nonce = get_random_bytes(12)`: Membuat *nonce* (number used once) yang unik untuk setiap enkripsi. Ini adalah syarat keamanan untuk mode GCM.
    *   `cipher.encrypt_and_digest(plaintext)`: Melakukan enkripsi pada `plaintext` dan menghasilkan `ciphertext` serta `tag` (untuk autentikasi).
    *   Fungsi ini juga mengukur waktu yang dibutuhkan untuk proses enkripsi (`t1 - t0`).

```python
def aes_gcm_encrypt(key: bytes, plaintext: bytes):
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    t0 = time.perf_counter()
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    t1 = time.perf_counter()
    return {
        'ciphertext': ciphertext,
        'nonce': nonce,
        'tag': tag,
        'enc_time_s': t1 - t0,
    }
```

*   **`aes_gcm_decrypt(key, nonce, tag, ciphertext)`**:
    *   Fungsi ini mendekripsi data.
    *   `cipher.decrypt_and_verify(ciphertext, tag)`: Proses ini tidak hanya mendekripsi `ciphertext` tetapi juga memverifikasi `tag`. Jika ciphertext atau nonce telah diubah, proses verifikasi akan gagal dan memunculkan error. Ini melindungi dari serangan manipulasi data.
    *   Fungsi ini juga mengukur waktu yang dibutuhkan untuk dekripsi.

```python
def aes_gcm_decrypt(key: bytes, nonce: bytes, tag: bytes, ciphertext: bytes):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    t0 = time.perf_counter()
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    t1 = time.perf_counter()
    return {'plaintext': plaintext, 'dec_time_s': t1 - t0}
```

#### 2. Fungsi RSA (`rsa_generate`, `rsa_encrypt`, `rsa_decrypt`)
*   **`rsa_generate(bits=2048)`**:
    *   Membuat pasangan kunci RSA (*private key* dan *public key*) dengan panjang `2048 bits`. Semakin besar panjang bit, semakin aman, tetapi prosesnya juga lebih lambat.

```python
def rsa_generate(bits=2048):
    key = RSA.generate(bits)
    priv = key
    pub = key.publickey()
    return priv, pub
```

*   **`rsa_encrypt(pubkey, data)`**:
    *   Mengenkripsi data menggunakan *public key*.
    *   `PKCS1_OAEP.new(pubkey)`: Menggunakan skema padding **OAEP**. Padding ini adalah standar modern yang menambahkan elemen acak pada proses enkripsi untuk mencegah beberapa jenis serangan.
    *   Mengukur waktu enkripsi.

```python
def rsa_encrypt(pubkey: RSA.RsaKey, data: bytes):
    cipher = PKCS1_OAEP.new(pubkey)
    t0 = time.perf_counter()
    ct = cipher.encrypt(data)
    t1 = time.perf_counter()
    return {'ciphertext': ct, 'enc_time_s': t1 - t0}
```

*   **`rsa_decrypt(privkey, ciphertext)`**:
    *   Mendekripsi data menggunakan *private key* yang sesuai.
    *   Hanya pemilik *private key* yang dapat mendekripsi data yang dienkripsi dengan *public key*.
    *   Mengukur waktu dekripsi.

```python
def rsa_decrypt(privkey: RSA.RsaKey, ciphertext: bytes):
    cipher = PKCS1_OAEP.new(privkey)
    t0 = time.perf_counter()
    pt = cipher.decrypt(ciphertext)
    t1 = time.perf_counter()
    return {'plaintext': pt, 'dec_time_s': t1 - t0}
```

#### 3. Logika Inti dan Perbandingan (`try_direct_rsa`, `rsa_hybrid_encrypt`, `compare_encryption`)
*   **`try_direct_rsa(...)`**:
    *   RSA tidak dapat mengenkripsi data yang lebih besar dari ukuran kuncinya (dikurangi overhead padding). Fungsi ini memeriksa apakah panjang `plaintext` melebihi batas tersebut.
    *   Jika `plaintext` cukup pendek, fungsi ini akan melakukan enkripsi RSA secara langsung dan mengembalikannya. Jika tidak, ia mengembalikan `None`.

```python
def try_direct_rsa(pubkey: RSA.RsaKey, privkey: RSA.RsaKey, plaintext: bytes):
    # Try direct RSA; if message too long, return None
    # PKCS1_OAEP max size is key_size_in_bytes - 2*hash_len - 2 (hash_len=20 for SHA1)
    k = pubkey.size_in_bytes()
    # assume SHA1 for PKCS1_OAEP default in pycryptodome => hash size 20
    max_len = k - 2 * 20 - 2
    if len(plaintext) <= max_len:
        enc = rsa_encrypt(pubkey, plaintext)
        dec = rsa_decrypt(privkey, enc['ciphertext'])
        return {
            'mode': 'direct',
            'enc': enc,
            'dec': dec,
        }
    return None
```

*   **`rsa_hybrid_encrypt(...)`**:
    *   Ini adalah solusi jika data terlalu panjang untuk RSA. Metode ini disebut **Enkripsi Hibrida**.
    1.  Sebuah kunci AES acak (misal, 32 bytes untuk AES-256) dibuat (`aes_key`).
    2.  Data `plaintext` yang besar dienkripsi menggunakan AES dengan `aes_key` tersebut (proses ini cepat).
    3.  `aes_key` yang ukurannya kecil kemudian dienkripsi menggunakan RSA dengan *public key* penerima (proses ini lambat, tapi tidak masalah karena datanya kecil).
    *   Hasil akhirnya adalah gabungan dari: `kunci AES terenkripsi RSA` + `data terenkripsi AES`.

```python
def rsa_hybrid_encrypt(pubkey: RSA.RsaKey, privkey: RSA.RsaKey, plaintext: bytes):
    # Hybrid: generate random AES key, encrypt plaintext with AES-GCM, then encrypt AES key with RSA
    aes_key = get_random_bytes(32)  # AES-256
    aes_res = aes_gcm_encrypt(aes_key, plaintext)
    rsa_res = rsa_encrypt(pubkey, aes_key)
    # decrypt AES key with RSA private to measure time
    rsa_dec = rsa_decrypt(privkey, rsa_res['ciphertext'])
    aes_dec = aes_gcm_decrypt(rsa_dec['plaintext'], aes_res['nonce'], aes_res['tag'], aes_res['ciphertext'])
    return {
        'mode': 'hybrid',
        'rsa_encrypted_key': rsa_res['ciphertext'],
        'rsa_enc_time_s': rsa_res['enc_time_s'],
        'aes_part': aes_res,
        'aes_decrypt_after_rsa': aes_dec,
        'rsa_decrypt_time_s': rsa_dec['dec_time_s'],
    }
```

*   **`compare_encryption(plaintext)`**:
    *   Fungsi orkestrasi utama.
    *   Pertama, ia menjalankan enkripsi dan dekripsi AES pada `plaintext`.
    *   Kemudian, ia mencoba enkripsi RSA:
        *   Jika `try_direct_rsa` berhasil, ia menggunakan mode "Direct RSA".
        *   Jika gagal (karena pesan terlalu panjang), ia beralih ke mode "Hybrid RSA+AES" menggunakan `rsa_hybrid_encrypt`.
    *   Terakhir, ia mencetak hasil perbandingan `ukuran ciphertext`, `waktu enkripsi`, dan `waktu dekripsi` antara AES dan RSA secara berdampingan.

```python
def compare_encryption(plaintext: str):
    plaintext_b = plaintext.encode('utf-8')
    
    print(f"Plaintext: '{plaintext}'")
    print(f"Panjang plaintext: {len(plaintext_b)} bytes")
    print("=" * 50)

    # AES Encryption
    print("🔐 AES ENCRYPTION")
    aes_key = get_random_bytes(32)  # 256-bit key
    aes_res = aes_gcm_encrypt(aes_key, plaintext_b)
    print(f"Ciphertext (base64): {b64(aes_res['ciphertext'])}")
    print(f"Ukuran ciphertext: {len(aes_res['ciphertext'])} bytes")
    print(f"Waktu enkripsi: {aes_res['enc_time_s']*1000:.3f} ms")
    
    # AES Decryption
    print("\n🔓 AES DECRYPTION")
    aes_dec = aes_gcm_decrypt(aes_key, aes_res['nonce'], aes_res['tag'], aes_res['ciphertext'])
    print(f"Plaintext hasil dekripsi: '{aes_dec['plaintext'].decode('utf-8')}'")
    print(f"Waktu dekripsi: {aes_dec['dec_time_s']*1000:.3f} ms")
    print(f"Dekripsi berhasil: {aes_dec['plaintext'] == plaintext_b}")
    print()

    # RSA Encryption
    print("🔐 RSA ENCRYPTION")
    priv, pub = rsa_generate(2048)
    
    # Try direct RSA first
    direct = try_direct_rsa(pub, priv, plaintext_b)
    if direct is not None:
        print("Mode: Direct RSA")
        print(f"Ciphertext (base64): {b64(direct['enc']['ciphertext'])}")
        print(f"Ukuran ciphertext: {len(direct['enc']['ciphertext'])} bytes")
        print(f"Waktu enkripsi: {direct['enc']['enc_time_s']*1000:.3f} ms")
        
        print("\n🔓 RSA DECRYPTION")
        print(f"Plaintext hasil dekripsi: '{direct['dec']['plaintext'].decode('utf-8')}'")
        print(f"Waktu dekripsi: {direct['dec']['dec_time_s']*1000:.3f} ms")
        print(f"Dekripsi berhasil: {direct['dec']['plaintext'] == plaintext_b}")
        rsa_size = len(direct['enc']['ciphertext'])
        rsa_enc_time = direct['enc']['enc_time_s']
        rsa_dec_time = direct['dec']['dec_time_s']
    else:
        print("Mode: Hybrid RSA+AES (pesan terlalu panjang)")
        hybrid = rsa_hybrid_encrypt(pub, priv, plaintext_b)
        print(f"RSA-encrypted key: {b64(hybrid['rsa_encrypted_key'])}")
        print(f"AES ciphertext: {b64(hybrid['aes_part']['ciphertext'])}")
        total_size = len(hybrid['rsa_encrypted_key']) + len(hybrid['aes_part']['ciphertext'])
        print(f"Total ukuran: {total_size} bytes")
        rsa_enc_time = hybrid['rsa_enc_time_s'] + hybrid['aes_part']['enc_time_s']
        rsa_dec_time = hybrid['rsa_decrypt_time_s'] + hybrid['aes_decrypt_after_rsa']['dec_time_s']
        print(f"Waktu enkripsi total: {rsa_enc_time*1000:.3f} ms")
        
        print("\n🔓 RSA HYBRID DECRYPTION")
        print(f"Plaintext hasil dekripsi: '{hybrid['aes_decrypt_after_rsa']['plaintext'].decode('utf-8')}'")
        print(f"Waktu dekripsi total: {rsa_dec_time*1000:.3f} ms")
        print(f"Dekripsi berhasil: {hybrid['aes_decrypt_after_rsa']['plaintext'] == plaintext_b}")
        rsa_size = total_size
    
    print()
    
    # Comparison
    print("📊 PERBANDINGAN")
    print(f"Ukuran ciphertext - AES: {len(aes_res['ciphertext'])} bytes | RSA: {rsa_size} bytes")
    print(f"Waktu enkripsi - AES: {aes_res['enc_time_s']*1000:.3f} ms | RSA: {rsa_enc_time*1000:.3f} ms")
    print(f"Waktu dekripsi - AES: {aes_dec['dec_time_s']*1000:.3f} ms | RSA: {rsa_dec_time*1000:.3f} ms")
    
    if rsa_size > len(aes_res['ciphertext']):
        ratio = rsa_size / len(aes_res['ciphertext'])
        print(f"RSA {ratio:.1f}x lebih besar dari AES")
    
    if rsa_enc_time > aes_res['enc_time_s']:
        ratio = rsa_enc_time / aes_res['enc_time_s']
        print(f"RSA {ratio:.1f}x lebih lambat dari AES (enkripsi)")

    return True
```

### Alur Kerja Program

Saat Anda menjalankan `python encrypt_compare.py`:

1.  Program akan meminta Anda memasukkan sebuah teks rahasia.
2.  Teks tersebut diubah menjadi format bytes.
3.  **Proses AES**: Teks dienkripsi dan didekripsi dengan AES-256. Waktu dan ukuran hasilnya dicatat.
4.  **Proses RSA**:
    *   Program mengecek panjang teks.
    *   **Jika teks pendek**: Enkripsi dan dekripsi dilakukan langsung dengan RSA-2048.
    *   **Jika teks panjang**: Program otomatis menggunakan pendekatan hibrida (AES untuk data, RSA untuk kunci AES).
    *   Waktu dan ukuran total dicatat.
5.  **Tampilan Hasil**: Program menampilkan ringkasan di terminal yang berisi:
    *   Ciphertext (dalam format Base64 agar mudah dibaca).
    *   Ukuran ciphertext dalam bytes.
    *   Waktu eksekusi dalam milidetik (ms).
    *   Status keberhasilan dekripsi.
    *   Tabel perbandingan akhir yang menyoroti perbedaan kinerja antara AES dan RSA.

### Analisis dan Kesimpulan

Berdasarkan kode dan laporan (`report.md`), kesimpulan yang ditarik sangat jelas:

*   **Kecepatan**: **AES jauh lebih cepat** daripada RSA untuk enkripsi dan dekripsi data. Perbedaannya bisa puluhan hingga ratusan kali lipat, terutama untuk data berukuran besar.
*   **Ukuran Ciphertext**:
    *   Ciphertext **AES** memiliki ukuran yang hampir sama dengan plaintext-nya (ditambah sedikit overhead untuk nonce dan tag).
    *   Ciphertext **RSA** (mode direct) memiliki ukuran yang besar dan tetap (sama dengan ukuran kunci, misal 256 byte untuk RSA-2048), bahkan untuk pesan yang sangat pendek. Ini membuatnya tidak efisien untuk data besar.
*   **Kasus Penggunaan**:
    *   **AES** sangat ideal untuk mengenkripsi **data dalam jumlah besar** (file, streaming, database) karena kecepatannya.
    *   **RSA** tidak cocok untuk data besar. Kegunaan utamanya adalah untuk **mengamankan pertukaran kunci** (seperti dalam enkripsi hibrida) atau untuk **tanda tangan digital**, di mana hanya data hash yang berukuran kecil yang dienkripsi/ditandatangani.

Proyek ini secara praktis mendemonstrasikan mengapa dalam aplikasi nyata (seperti HTTPS/TLS), kedua jenis kriptografi ini digunakan bersama-sama: RSA untuk otentikasi dan pertukaran kunci sesi secara aman, dan AES untuk mengenkripsi semua lalu lintas data sesudahnya.
