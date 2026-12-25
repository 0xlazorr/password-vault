"""Cryptographic primitives for the password vault."""

import os
from dataclasses import dataclass
from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32

MIN_TIME_COST = 1
MAX_TIME_COST = 16
MIN_PARALLELISM = 1
MAX_PARALLELISM = 16
MAX_MEMORY_COST_KIB = 512 * 1024  # 512 MiB pre-auth DoS cap


def zeroize(buf: bytearray) -> None:
    """Overwrite a mutable buffer with zeros in place."""
    for i in range(len(buf)):
        buf[i] = 0


@dataclass(frozen=True)
class Argon2Params:
    time_cost: int = 3
    memory_cost: int = 65536  # 64 MiB in KiB
    parallelism: int = 4

    def validate(
        self,
        *,
        max_time_cost: int = MAX_TIME_COST,
        max_memory_cost: int = MAX_MEMORY_COST_KIB,
        max_parallelism: int = MAX_PARALLELISM,
    ) -> None:
        for field_name, value in (
            ("time_cost", self.time_cost),
            ("memory_cost", self.memory_cost),
            ("parallelism", self.parallelism),
        ):
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(f"Invalid Argon2 {field_name}: {value!r}")
        if not (MIN_TIME_COST <= self.time_cost <= max_time_cost):
            raise ValueError(f"Invalid Argon2 time_cost: {self.time_cost}")
        if not (MIN_PARALLELISM <= self.parallelism <= max_parallelism):
            raise ValueError(f"Invalid Argon2 parallelism: {self.parallelism}")
        min_mem = 8 * self.parallelism
        if not (min_mem <= self.memory_cost <= max_memory_cost):
            raise ValueError(f"Invalid Argon2 memory_cost: {self.memory_cost}")


def derive_key(password: str, salt: bytes, params: Argon2Params | None = None) -> bytes:
    """Derive a 32-byte key from master password and salt using Argon2id."""
    if len(salt) != SALT_LEN:
        raise ValueError(f"Salt must be {SALT_LEN} bytes")
    p = params or Argon2Params()
    p.validate()
    pw_buf = bytearray(password.encode("utf-8"))
    try:
        return hash_secret_raw(
            secret=bytes(pw_buf),
            salt=salt,
            time_cost=p.time_cost,
            memory_cost=p.memory_cost,
            parallelism=p.parallelism,
            hash_len=KEY_LEN,
            type=Type.ID,
        )
    except HashingError as exc:
        raise ValueError(f"Argon2 key derivation failed: {exc}") from exc
    finally:
        zeroize(pw_buf)


def encrypt(plaintext: bytes | bytearray, key: bytes | bytearray, associated_data: bytes = b"") -> tuple[bytes, bytes]:
    """Encrypt plaintext with AES-256-GCM using a fresh 12-byte random nonce."""
    if len(key) != KEY_LEN:
        raise ValueError(f"Key must be {KEY_LEN} bytes")
    nonce = os.urandom(NONCE_LEN)
    aesgcm = AESGCM(bytes(key))
    ciphertext = aesgcm.encrypt(nonce, bytes(plaintext), associated_data)
    return nonce, ciphertext


def decrypt(nonce: bytes, ciphertext: bytes, key: bytes | bytearray, associated_data: bytes = b"") -> bytes:
    """Decrypt AES-256-GCM ciphertext; raises InvalidTag on tampering or wrong key."""
    if len(key) != KEY_LEN:
        raise ValueError(f"Key must be {KEY_LEN} bytes")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"Nonce must be {NONCE_LEN} bytes")
    aesgcm = AESGCM(bytes(key))
    return aesgcm.decrypt(nonce, ciphertext, associated_data)
