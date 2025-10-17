
import os
import base64
import hashlib
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

PBKDF2_ITERS = 10_000
PBKDF2_DKLEN = 32  # 256-bit key

def b64(x: bytes) -> str:
    return base64.b64encode(x).decode('utf-8')

def ub64(s: str) -> bytes:
    return base64.b64decode(s.encode('utf-8'))

def derive_key(password: str, salt: bytes, iters: int = PBKDF2_ITERS, dklen: int = PBKDF2_DKLEN) -> bytes:
    """
    Derive a symmetric key from a password using PBKDF2-HMAC-SHA256.
    Use named args or careful ordering to avoid mistakes.
    """
    return PBKDF2(password.encode('utf-8'), salt, dklen, count=iters, hmac_hash_module=SHA256)

def create_master_meta(password: str):
    """
    Create vault metadata: salt, iterations, and store a verifier (SHA-256 of derived key).
    This doesn't store the master password itself.
    """
    salt = get_random_bytes(16)
    iters = PBKDF2_ITERS
    master_key = derive_key(password, salt, iters=iters, dklen=PBKDF2_DKLEN)
    verifier = hashlib.sha256(master_key).hexdigest()
    return {
        "pbkdf2_salt": b64(salt),
        "pbkdf2_iters": iters,
        "master_hash": verifier
    }

def verify_master_password(password: str, vault_meta: dict) -> bool:
    salt = ub64(vault_meta['pbkdf2_salt'])
    iters = int(vault_meta['pbkdf2_iters'])
    key = derive_key(password, salt, iters=iters, dklen=PBKDF2_DKLEN)
    verifier = hashlib.sha256(key).hexdigest()
    return verifier == vault_meta['master_hash']

def generate_rsa_keypair(bits: int = 2048):
    """
    Generate RSA keypair. Return (private_pem_bytes, public_pem_bytes).
    """
    key = RSA.generate(bits)
    priv_pem = key.export_key()
    pub_pem = key.publickey().export_key()
    return priv_pem, pub_pem

def encrypt_private_key_with_master(priv_pem: bytes, master_key: bytes):
    """
    Encrypt RSA private key bytes with AES-GCM using the master_key.
    master_key must be appropriate length (16/24/32 bytes) — PBKDF2 gives 32 bytes by default.
    Returns dict with base64-encoded nonce, ciphertext, tag.
    """
    if len(master_key) not in (16, 24, 32):
        raise ValueError("master_key must be 16/24/32 bytes for AES")
    nonce = get_random_bytes(12)
    cipher = AES.new(master_key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(priv_pem)
    return {"nonce": b64(nonce), "ciphertext": b64(ct), "tag": b64(tag)}

def decrypt_private_key_with_master(enc_struct: dict, master_key: bytes) -> bytes:
    nonce = ub64(enc_struct['nonce'])
    ct = ub64(enc_struct['ciphertext'])
    tag = ub64(enc_struct['tag'])
    cipher = AES.new(master_key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)

def rsa_wrap_aes_key(pub_pem: bytes, aes_key: bytes) -> bytes:
    """
    Use RSA public key to encrypt (wrap) the AES key. Returns raw bytes.
    """
    rsa_key = RSA.import_key(pub_pem)
    cipher_rsa = PKCS1_OAEP.new(rsa_key)
    return cipher_rsa.encrypt(aes_key)

def rsa_unwrap_aes_key(enc_aes_key: bytes, priv_pem: bytes) -> bytes:
    """
    Use RSA private key to decrypt (unwrap) the AES key. Returns raw AES key bytes.
    """
    rsa_key = RSA.import_key(priv_pem)
    cipher_rsa = PKCS1_OAEP.new(rsa_key)
    return cipher_rsa.decrypt(enc_aes_key)

def aes_encrypt(plaintext: bytes, aes_key: bytes):


    """
    AES-GCM encrypt plaintext with provided aes_key.
    Returns dict with base64 nonce, ciphertext, tag.
    """


    nonce = get_random_bytes(12)
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return {"nonce": b64(nonce), "ciphertext": b64(ct), "tag": b64(tag)}

def aes_decrypt(enc_struct: dict, aes_key: bytes) -> bytes:
    nonce = ub64(enc_struct['nonce'])
    ct = ub64(enc_struct['ciphertext'])
    tag = ub64(enc_struct['tag'])
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)

def generate_aes_key() -> bytes:
    return get_random_bytes(32)  # 256-bit AES key
