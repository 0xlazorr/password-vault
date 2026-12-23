# password-vault

Encrypted command-line password vault using Argon2id and AES-256-GCM.

## Architecture

Derives a 32-byte key from a master password using Argon2id with header-stored cost bounds, encrypts login records with AES-256-GCM using fresh 96-bit nonces and authenticated header metadata, zeroizes mutable buffers after use, and writes vault files atomically with 0600 permissions.

## Usage & Verification

```bash
python cli.py --vault my.vlt init
python cli.py --vault my.vlt add github --username alice
pytest -q tests/test_vault.py
```
