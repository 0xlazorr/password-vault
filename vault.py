"""Encrypted vault storage and in-memory operations."""

import json
import os
import struct
import tempfile
from pathlib import Path
from cryptography.exceptions import InvalidTag

from crypto import Argon2Params, NONCE_LEN, SALT_LEN, decrypt, derive_key, encrypt, zeroize

MAGIC = b"VLT1"
VERSION = 1
HEADER_FMT = ">4sBIII"  # magic(4) | version(1) | time_cost(4) | memory_cost(4) | parallelism(4)
HEADER_SIZE = struct.calcsize(HEADER_FMT)
TAG_LEN = 16


class VaultError(Exception):
    """Base error for vault operations."""


class WrongPasswordError(VaultError):
    """Raised when the master password is incorrect or the file is tampered."""


class VaultFormatError(VaultError):
    """Raised when the vault file header or payload is malformed."""


def _fsync_directory(directory: Path) -> None:
    dir_fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def load(path: str | Path, password: str, params_override: Argon2Params | None = None) -> dict:
    """Load and decrypt a vault file into a Python dict."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Vault file not found: {p}")

    raw = p.read_bytes()
    min_len = HEADER_SIZE + SALT_LEN + NONCE_LEN + TAG_LEN
    if len(raw) < min_len:
        raise VaultFormatError("Vault file is too short or corrupted")

    magic, version, time_cost, memory_cost, parallelism = struct.unpack(
        HEADER_FMT, raw[:HEADER_SIZE]
    )
    if magic != MAGIC:
        raise VaultFormatError("Invalid vault magic bytes")
    if version != VERSION:
        raise VaultFormatError(f"Unsupported vault version: {version}")

    params = params_override or Argon2Params(
        time_cost=time_cost, memory_cost=memory_cost, parallelism=parallelism
    )
    try:
        params.validate()
    except ValueError as exc:
        raise VaultFormatError(f"Malformed Argon2 header parameters: {exc}") from exc

    offset = HEADER_SIZE
    salt = raw[offset : offset + SALT_LEN]
    offset += SALT_LEN
    nonce = raw[offset : offset + NONCE_LEN]
    offset += NONCE_LEN
    ciphertext = raw[offset:]
    header_aad = raw[: HEADER_SIZE + SALT_LEN]

    key_buf = bytearray(derive_key(password, salt, params))
    pt_buf = bytearray()
    try:
        plaintext = decrypt(nonce, ciphertext, key_buf, associated_data=header_aad)
        pt_buf.extend(plaintext)
        data = json.loads(pt_buf.decode("utf-8"))
    except InvalidTag as exc:
        raise WrongPasswordError("Incorrect master password or tampered vault file") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultFormatError("Decrypted vault data is not valid JSON") from exc
    finally:
        zeroize(key_buf)
        zeroize(pt_buf)

    if not isinstance(data, dict):
        raise VaultFormatError("Vault root must be a JSON object")
    return data


def save(path: str | Path, password: str, data: dict, params: Argon2Params | None = None) -> None:
    """Encrypt and atomically save the vault dict to disk with 0600 permissions."""
    p = Path(path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    argon_params = params or Argon2Params()
    argon_params.validate()

    salt = os.urandom(SALT_LEN)
    header = struct.pack(
        HEADER_FMT,
        MAGIC,
        VERSION,
        argon_params.time_cost,
        argon_params.memory_cost,
        argon_params.parallelism,
    )
    header_aad = header + salt

    key_buf = bytearray(derive_key(password, salt, argon_params))
    pt_buf = bytearray(json.dumps(data, sort_keys=True).encode("utf-8"))
    try:
        nonce, ciphertext = encrypt(pt_buf, key_buf, associated_data=header_aad)
    finally:
        zeroize(key_buf)
        zeroize(pt_buf)

    blob = header_aad + nonce + ciphertext
    fd, tmp_name = tempfile.mkstemp(prefix=".vault_", dir=str(p.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, p)
        _fsync_directory(p.parent)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def add_entry(vault: dict, name: str, username: str, password: str, notes: str = "") -> None:
    if not name:
        raise ValueError("Entry name must not be empty")
    vault[name] = {"username": username, "password": password, "notes": notes}


def get_entry(vault: dict, name: str) -> dict | None:
    return vault.get(name)


def list_entries(vault: dict) -> list[str]:
    return sorted(vault.keys())


def delete_entry(vault: dict, name: str) -> bool:
    if name in vault:
        del vault[name]
        return True
    return False
