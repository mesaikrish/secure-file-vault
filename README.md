# 🔐 Secure File Vault

A password-based file encryption vault in Python: encrypt a file with a password, decrypt it later, and detect any tampering or wrong password before a single byte is released.

> BTech CSE (Cyber Security) portfolio project by [@mesaikrish](https://github.com/mesaikrish).
> ⚠️ **Educational project.** It demonstrates sound constructions with the standard library, but for real secrets prefer audited tools (age, GPG, VeraCrypt, BitLocker). Never lose the password — there is no recovery.

## Features
- **PBKDF2-HMAC-SHA256** key derivation (600,000 iterations, random 16-byte salt per file)
- Authenticated encryption: keystream from HMAC-SHA256 in counter mode (encrypt-then-MAC)
- **Tamper detection** — HMAC tag verified with constant-time comparison before decryption
- Hidden password prompt via `getpass`, with confirmation on encrypt
- Self-describing `.vault` format: magic header + salt + nonce + tag + ciphertext
- Zero dependencies — Python standard library only

## Tech Stack
Python 3.8+ · `hashlib`, `hmac`, `secrets`, `getpass`, `argparse`

## Usage
```bash
git clone https://github.com/mesaikrish/secure-file-vault.git
cd secure-file-vault
python secure_file_vault.py encrypt secret.txt            # -> secret.txt.vault
python secure_file_vault.py decrypt secret.txt.vault      # -> secret.txt
python secure_file_vault.py --demo
```

## How It Works
1. A random salt + your password go through PBKDF2 to derive separate encryption and MAC keys.
2. Plaintext is XORed with an HMAC-based keystream (unique nonce per file, never reused with the same key).
3. An HMAC tag over header + ciphertext is stored; decryption verifies the tag first, so modified files or wrong passwords are rejected.

This mirrors the design of real authenticated-encryption formats: **derive keys slowly, encrypt, then MAC — and verify before decrypting.**

## Limitations
- Standard library has no AES/ChaCha; production code should use AES-GCM or ChaCha20-Poly1305 from a vetted library.
- Whole file is loaded in memory; large files need chunked streaming.

## Future Improvements
- AES-GCM via `cryptography`, Argon2id KDF, folder encryption, key files

## Author
**mesaikrish** — BTech CSE, Cyber Security. Open to internships and collaboration.

## Licence
MIT — free to use for learning.
