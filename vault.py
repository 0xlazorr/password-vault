"""Encrypted vault storage, explicit session FSM, and in-memory operations."""

from enum import Enum
import json
import os
import struct
import tempfile
from pathlib import Path
from cryptography.exceptions import InvalidTag

from crypto import (
    Argon2Params,
    MAX_MEMORY_COST_KIB,
    MAX_PARALLELISM,
    MAX_TIME_COST,
    NONCE_LEN,
    SALT_LEN,
    decrypt,
    derive_key,
    encrypt,
    zeroize,
)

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


class VaultStateError(VaultError):
    """Raised when an operation violates the VaultSession state machine."""


class VaultState(Enum):
    """Explicit lifecycle states for an in-memory vault session."""

    LOCKED = "locked"
    UNLOCKED = "unlocked"
    DIRTY = "dirty"


_VALID_TRANSITIONS: dict[VaultState, frozenset[VaultState]] = {
    VaultState.LOCKED: frozenset({VaultState.UNLOCKED}),
    VaultState.UNLOCKED: frozenset({VaultState.DIRTY, VaultState.LOCKED}),
    VaultState.DIRTY: frozenset({VaultState.DIRTY, VaultState.UNLOCKED, VaultState.LOCKED}),
}


def _fsync_directory(directory: Path) -> None:
    dir_fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def load_with_params(
    path: str | Path,
    password: str,
    params_override: Argon2Params | None = None,
    *,
    max_time_cost: int = MAX_TIME_COST,
    max_memory_cost: int = MAX_MEMORY_COST_KIB,
    max_parallelism: int = MAX_PARALLELISM,
) -> tuple[dict, Argon2Params]:
    """Load and decrypt a vault file, returning both the data dict and header KDF params."""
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
        params.validate(
            max_time_cost=max_time_cost,
            max_memory_cost=max_memory_cost,
            max_parallelism=max_parallelism,
        )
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
    return data, params


def load(
    path: str | Path,
    password: str,
    params_override: Argon2Params | None = None,
    *,
    max_time_cost: int = MAX_TIME_COST,
    max_memory_cost: int = MAX_MEMORY_COST_KIB,
    max_parallelism: int = MAX_PARALLELISM,
) -> dict:
    """Load and decrypt a vault file into a Python dict."""
    data, _ = load_with_params(
        path,
        password,
        params_override=params_override,
        max_time_cost=max_time_cost,
        max_memory_cost=max_memory_cost,
        max_parallelism=max_parallelism,
    )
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
        f = os.fdopen(fd, "wb")
        fd = -1
        with f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, p)
        _fsync_directory(p.parent)
    except Exception:
        if fd != -1:
            os.close(fd)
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


class VaultSession:
    """Explicit FSM managing vault lifecycle: LOCKED -> UNLOCKED -> DIRTY -> LOCKED.

    Preserves the vault header's Argon2Params across subsequent saves and zeroizes
    master password material when locked.
    """

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._state = VaultState.LOCKED
        self._entries: dict | None = None
        self._params: Argon2Params | None = None
        self._master_buf: bytearray | None = None

    @property
    def path(self) -> Path:
        return self._path

    @property
    def state(self) -> VaultState:
        return self._state

    @property
    def params(self) -> Argon2Params | None:
        return self._params

    def _transition(self, target: VaultState) -> None:
        allowed = _VALID_TRANSITIONS[self._state]
        if target not in allowed:
            raise VaultStateError(
                f"Invalid vault session transition: {self._state.value} -> {target.value}"
            )
        self._state = target

    def _require_unlocked(self) -> dict:
        if self._state not in (VaultState.UNLOCKED, VaultState.DIRTY) or self._entries is None:
            raise VaultStateError("Vault session is locked")
        return self._entries

    def initialize(self, password: str, params: Argon2Params | None = None) -> None:
        if self._state != VaultState.LOCKED:
            raise VaultStateError("Vault session must be locked before initialize")
        if not password:
            raise ValueError("Master password must not be empty")
        chosen_params = params or Argon2Params()
        chosen_params.validate()
        save(self._path, password, {}, params=chosen_params)
        self._entries = {}
        self._params = chosen_params
        self._master_buf = bytearray(password.encode("utf-8"))
        self._transition(VaultState.UNLOCKED)

    def unlock(self, password: str, params_override: Argon2Params | None = None) -> None:
        if self._state != VaultState.LOCKED:
            raise VaultStateError("Vault session is already unlocked")
        data, header_params = load_with_params(self._path, password, params_override=params_override)
        self._entries = data
        self._params = header_params
        self._master_buf = bytearray(password.encode("utf-8"))
        self._transition(VaultState.UNLOCKED)

    def add(self, name: str, username: str, password: str, notes: str = "") -> None:
        entries = self._require_unlocked()
        add_entry(entries, name, username, password, notes)
        self._transition(VaultState.DIRTY)

    def get(self, name: str) -> dict | None:
        entries = self._require_unlocked()
        entry = get_entry(entries, name)
        return dict(entry) if entry is not None else None

    def list(self) -> list[str]:
        entries = self._require_unlocked()
        return list_entries(entries)

    def delete(self, name: str) -> bool:
        entries = self._require_unlocked()
        deleted = delete_entry(entries, name)
        if deleted:
            self._transition(VaultState.DIRTY)
        return deleted

    def save(self) -> None:
        entries = self._require_unlocked()
        if self._master_buf is None:
            raise VaultStateError("Vault session has no active credentials")
        master = self._master_buf.decode("utf-8")
        save(self._path, master, entries, params=self._params)
        if self._state == VaultState.DIRTY:
            self._transition(VaultState.UNLOCKED)

    def lock(self) -> None:
        self._transition(VaultState.LOCKED)
        if self._master_buf is not None:
            zeroize(self._master_buf)
            self._master_buf = None
        if self._entries is not None:
            self._entries.clear()
            self._entries = None
        self._params = None

    def __enter__(self) -> "VaultSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._state != VaultState.LOCKED:
            self.lock()
