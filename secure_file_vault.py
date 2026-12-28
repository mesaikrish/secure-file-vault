"""Secure File Vault - PBKDF2 + authenticated encryption (educational).

Format: MAGIC(8) | salt(16) | nonce(16) | tag(32) | ciphertext
Author: mesaikrish (BTech CSE, Cyber Security).
"""
import argparse, getpass, hashlib, hmac, secrets
from pathlib import Path

MAGIC = b"VAULTv1\x00"
ITERATIONS = 600_000

def derive_keys(password, salt):
    material = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS, dklen=64)
    return material[:32], material[32:]  # encryption key, MAC key

def keystream(key, nonce, length):
    out, counter = bytearray(), 0
    while len(out) < length:
        out += hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        counter += 1
    return bytes(out[:length])

def xor(data, stream):
    return bytes(a ^ b for a, b in zip(data, stream))

def encrypt_bytes(plaintext, password):
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(16)
    enc_key, mac_key = derive_keys(password, salt)
    ciphertext = xor(plaintext, keystream(enc_key, nonce, len(plaintext)))
    header = MAGIC + salt + nonce
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    return header + tag + ciphertext

def decrypt_bytes(blob, password):
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 64:
        raise ValueError("Not a valid .vault file.")
    offset = len(MAGIC)
    salt, nonce, tag = blob[offset:offset+16], blob[offset+16:offset+32], blob[offset+32:offset+64]
    ciphertext = blob[offset+64:]
    enc_key, mac_key = derive_keys(password, salt)
    expected = hmac.new(mac_key, blob[:offset+32] + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Authentication failed: wrong password or file was tampered with.")
    return xor(ciphertext, keystream(enc_key, nonce, len(ciphertext)))

def main():
    p = argparse.ArgumentParser(description="Secure file vault (educational).")
    p.add_argument("action", nargs="?", choices=["encrypt", "decrypt"])
    p.add_argument("file", nargs="?")
    p.add_argument("-o", "--output")
    p.add_argument("--demo", action="store_true")
    a = p.parse_args()
    if a.demo:
        secret = b"Launch codes are in the other vault."
        blob = encrypt_bytes(secret, "correct horse battery staple")
        print("Ciphertext (hex, first 64):", blob.hex()[:64], "...")
        print("Decrypted:", decrypt_bytes(blob, "correct horse battery staple").decode())
        try:
            decrypt_bytes(blob, "wrong password")
        except ValueError as exc:
            print("Wrong password correctly rejected:", exc)
        return
    if not a.action or not a.file: p.print_help(); return
    path = Path(a.file)
    if a.action == "encrypt":
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Confirm password: "):
            print("Passwords do not match."); return
        out = Path(a.output or str(path) + ".vault")
        out.write_bytes(encrypt_bytes(path.read_bytes(), password))
        print(f"Encrypted -> {out} (keep the password safe; no recovery exists)")
    else:
        password = getpass.getpass("Password: ")
        try: data = decrypt_bytes(path.read_bytes(), password)
        except ValueError as exc: print(exc); return
        out = Path(a.output or (str(path)[:-6] if str(path).endswith(".vault") else str(path) + ".dec"))
        out.write_bytes(data); print(f"Decrypted -> {out}")

if __name__ == "__main__":
    main()
