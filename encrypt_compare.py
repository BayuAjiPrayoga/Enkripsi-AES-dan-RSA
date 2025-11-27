"""
encrypt_compare.py - Sederhana

Program untuk membandingkan enkripsi AES dan RSA
Hasil langsung ditampilkan di terminal

Requires: pycryptodome
"""
import base64
import time

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes


def b64(x: bytes) -> str:
    return base64.b64encode(x).decode('utf-8')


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


def aes_gcm_decrypt(key: bytes, nonce: bytes, tag: bytes, ciphertext: bytes):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    t0 = time.perf_counter()
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    t1 = time.perf_counter()
    return {'plaintext': plaintext, 'dec_time_s': t1 - t0}


def rsa_generate(bits=2048):
    key = RSA.generate(bits)
    priv = key
    pub = key.publickey()
    return priv, pub


def rsa_encrypt(pubkey: RSA.RsaKey, data: bytes):
    cipher = PKCS1_OAEP.new(pubkey)
    t0 = time.perf_counter()
    ct = cipher.encrypt(data)
    t1 = time.perf_counter()
    return {'ciphertext': ct, 'enc_time_s': t1 - t0}


def rsa_decrypt(privkey: RSA.RsaKey, ciphertext: bytes):
    cipher = PKCS1_OAEP.new(privkey)
    t0 = time.perf_counter()
    pt = cipher.decrypt(ciphertext)
    t1 = time.perf_counter()
    return {'plaintext': pt, 'dec_time_s': t1 - t0}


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


def main():
    print('SOAL PRAKTIK 2 — Implementasi Kriptografi Simetris dan Asimetris')
    print('Perbandingan AES vs RSA')
    print()
    
    try:
        plaintext = input('Masukkan teks rahasia: ').strip()
        if not plaintext:
            print('Teks kosong, keluar.')
            return
            
        compare_encryption(plaintext)
        
    except Exception as e:
        print(f'Terjadi kesalahan: {e}')


if __name__ == '__main__':
    main()
