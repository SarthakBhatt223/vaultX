# main.py
# Simple CLI local password manager using layered crypto:

# PBKDF2 -> AES (private key encryption, per-entry AES) -> RSA (wrap AES keys)

# Commands: register, login, add, get, list, lock, exit

import os
import json
import uuid
import getpass
from crypto import (
    create_master_meta, verify_master_password, generate_rsa_keypair,
    encrypt_private_key_with_master, decrypt_private_key_with_master,
    generate_aes_key, aes_encrypt, aes_decrypt, rsa_wrap_aes_key, rsa_unwrap_aes_key,
    b64, ub64, derive_key
)

VAULT_FILE = "vault.json"

def save_vault(vault: dict):
    # Save JSON to disk (vault contains only encrypted blobs)
    with open(VAULT_FILE, "w") as f:
        json.dump(vault, f, indent=2)

def load_vault() -> dict:
    if not os.path.exists(VAULT_FILE):
        return None
    with open(VAULT_FILE, "r") as f:
        return json.load(f)

def register():
    """
    First-time setup: create master password, generate RSA keys, encrypt private key, save vault.json.
    """
    if os.path.exists(VAULT_FILE):
        print("Vault already exists. If you wish to re-create it, delete vault.json first.")
        return

    pw = getpass.getpass("Create master password: ")
    pw2 = getpass.getpass("Confirm master password: ")
    if pw != pw2:
        print("Passwords do not match. Aborting.")
        return

    print("[*] Creating vault metadata...")
    meta = create_master_meta(pw)

    # Generate RSA keypair
    print("[*] Generating RSA keypair (may take a second)...")
    priv_pem, pub_pem = generate_rsa_keypair()

    # Derive master_key using same salt & iterations to encrypt private key
    master_key = derive_key(pw, ub64(meta['pbkdf2_salt']), iters=meta['pbkdf2_iters'], dklen=32)

    # Encrypt private key with master_key
    enc_priv = encrypt_private_key_with_master(priv_pem, master_key)

    vault = {
        "meta": meta,
        "rsa": {
            "public_key": pub_pem.decode('utf-8'),
            "encrypted_private_key": enc_priv
        },
        "entries": []  # list of credential entries
    }

    save_vault(vault)
    try:
        # Try setting restrictive file permissions on Unix-like systems
        os.chmod(VAULT_FILE, 0o600)
    except Exception:
        pass

    print("Registration complete. Vault created (vault.json). Remember your master password!")

def login():
    """
    Verify master password and decrypt RSA private key into memory (session).
    Returns session dict { vault, priv_pem } or None on failure.
    """
    vault = load_vault()
    if not vault:
        print("No vault found. Run 'register' first.")
        return None

    pw = getpass.getpass("Master password: ")
    if not verify_master_password(pw, vault['meta']):
        print("Incorrect master password.")
        return None

    # derive master_key to decrypt private key
    master_key = derive_key(pw, ub64(vault['meta']['pbkdf2_salt']), iters=int(vault['meta']['pbkdf2_iters']), dklen=32)
    try:
        priv_pem = decrypt_private_key_with_master(vault['rsa']['encrypted_private_key'], master_key)
    except Exception as e:
        print("Failed to decrypt private key. Possible corruption or wrong password.")
        return None

    print("Login successful. Private key decrypted into session memory.")
    return {"vault": vault, "priv_pem": priv_pem}

def add_entry(session):


    """
    Add an entry: ask site name, username, password (or generate), then:
    - generate AES key
    - AES-encrypt the password
    - wrap AES key with RSA public key
    - store everything in vault['entries']
    """


    vault = session['vault']
    print("Add new credential")
    name = input("  Name (site/app): ").strip()
    username = input("  Username/email: ").strip()

    pw = getpass.getpass("  Password (leave empty to auto-generate): ")
    if pw == "":
        gen = b64(os.urandom(12))
        pw = gen
        print("  Generated password:", pw)

    # per-entry AES key
    aes_key = generate_aes_key()
    enc = aes_encrypt(pw.encode('utf-8'), aes_key)

    # wrap AES key with RSA public key stored in vault
    pub_pem = vault['rsa']['public_key'].encode('utf-8')
    wrapped = rsa_wrap_aes_key(pub_pem, aes_key)

    entry = {
        "id": str(uuid.uuid4()),
        "name": name,
        "username": username,
        "aes_wrapped_key": b64(wrapped),
        "ciphertext": enc['ciphertext'],
        "nonce": enc['nonce'],
        "tag": enc['tag'],
        "notes": ""
    }

    vault['entries'].append(entry)
    save_vault(vault)
    print(f"Saved entry '{name}' into vault.")

def list_entries(session):
    vault = session['vault']
    if not vault['entries']:
        print("No entries in vault.")
        return
    print("Entries:")
    for idx, e in enumerate(vault['entries'], 1):
        print(f" {idx}. {e['name']} (username: {e['username']})")

def get_entry(session):
    vault = session['vault']
    priv_pem = session['priv_pem']
    if not vault['entries']:
        print("No entries.")
        return
    list_entries(session)
    choice = input("Choose entry number: ").strip()
    try:
        ci = int(choice) - 1
        if ci < 0 or ci >= len(vault['entries']):
            raise IndexError
        e = vault['entries'][ci]
    except Exception:
        print("Invalid choice.")
        return

    # unwrap AES key using RSA private key (in memory)
    try:
        aes_key = rsa_unwrap_aes_key(ub64(e['aes_wrapped_key']), priv_pem)
    except Exception as ex:
        print("Failed to unwrap AES key:", ex)
        return

    try:
        pt = aes_decrypt({"ciphertext": e['ciphertext'], "nonce": e['nonce'], "tag": e['tag']}, aes_key)
        print("Decrypted password:", pt.decode('utf-8'))
    except Exception as ex:
        print("Failed to decrypt password (integrity check failed?):", ex)

def lock(session_ref: dict):
    """
    Clear session by returning None. session_ref is the variable holding session.
    """
    print("Session locked. Private key removed from memory.")
    return None

def prompt_loop():
    session = None
    print("Simple Local CLI Password Manager")
    print("Commands: register, login, add, get, list, lock, exit")
    while True:
        cmd = input("\nEnter command: ").strip().lower()
        if cmd == "register":
            register()
        elif cmd == "login":
            session = login()
        elif cmd == "add":
            if not session:
                print("Please login first.")
            else:
                add_entry(session)
        elif cmd == "list":
            if not session:
                print("Please login first.")
            else:
                list_entries(session)
        elif cmd == "get":
            if not session:
                print("Please login first.")
            else:
                get_entry(session)
        elif cmd == "lock":
            session = lock(session)
        elif cmd == "exit":
            print("Goodbye.")
            break
        elif cmd == "":
            continue
        else:
            print("Unknown command. Try: register, login, add, get, list, lock, exit")

if __name__ == "__main__":
    prompt_loop()
