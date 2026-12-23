"""Tests for the encrypted password vault."""

import os
import stat
import struct
import sys
import time
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cli import copy_to_clipboard, generate_password, main as cli_main
from crypto import Argon2Params, decrypt, derive_key, encrypt, zeroize
from vault import (
    HEADER_FMT,
    HEADER_SIZE,
    MAGIC,
    VERSION,
    VaultFormatError,
    WrongPasswordError,
    add_entry,
    delete_entry,
    get_entry,
    list_entries,
    load,
    save,
)

FAST_PARAMS = Argon2Params(time_cost=1, memory_cost=8192, parallelism=1)


def test_derive_key_deterministic_and_salt_sensitive():
    salt1 = b"0123456789abcdef"
    salt2 = b"fedcba9876543210"
    k1 = derive_key("correct horse", salt1, FAST_PARAMS)
    k2 = derive_key("correct horse", salt1, FAST_PARAMS)
    k3 = derive_key("correct horse", salt2, FAST_PARAMS)
    assert len(k1) == 32
    assert k1 == k2
    assert k1 != k3


def test_zeroize_clears_buffer():
    buf = bytearray(b"super-secret-key-material")
    zeroize(buf)
    assert buf == bytearray(len(buf))


def test_encrypt_decrypt_roundtrip_and_tamper():
    key = os.urandom(32)
    nonce, ct = encrypt(b"secret payload", key)
    assert decrypt(nonce, ct, key) == b"secret payload"

    tampered = bytearray(ct)
    tampered[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt(nonce, bytes(tampered), key)


def test_vault_roundtrip_permissions_wrong_password_and_magic(tmp_path: Path):
    vpath = tmp_path / "test.vlt"
    data = {}
    add_entry(data, "github", "alice", "s3cr3t", "2fa enabled")
    save(vpath, "master123", data, params=FAST_PARAMS)

    mode = stat.S_IMODE(vpath.stat().st_mode)
    assert mode == 0o600

    raw = vpath.read_bytes()
    assert raw[:4] == MAGIC

    loaded = load(vpath, "master123")
    assert get_entry(loaded, "github")["password"] == "s3cr3t"
    assert list_entries(loaded) == ["github"]

    with pytest.raises(WrongPasswordError):
        load(vpath, "wrong-password")

    tampered = bytearray(raw)
    tampered[-1] ^= 0x01
    vpath.write_bytes(bytes(tampered))
    with pytest.raises(WrongPasswordError):
        load(vpath, "master123")


def test_malformed_argon2_header_rejected_before_dos(tmp_path: Path):
    vpath = tmp_path / "dos.vlt"
    save(vpath, "master123", {"k": {"username": "u", "password": "p", "notes": ""}}, params=FAST_PARAMS)
    raw = bytearray(vpath.read_bytes())

    # Craft absurd memory_cost (0xFFFFFFFF KiB) and zero time_cost
    raw[:HEADER_SIZE] = struct.pack(HEADER_FMT, MAGIC, VERSION, 0, 0xFFFFFFFF, 1)
    vpath.write_bytes(bytes(raw))

    with pytest.raises(VaultFormatError, match="Malformed Argon2 header"):
        load(vpath, "master123")


def test_saving_twice_produces_different_ciphertexts(tmp_path: Path):
    vpath1 = tmp_path / "v1.vlt"
    vpath2 = tmp_path / "v2.vlt"
    data = {"email": {"username": "bob", "password": "pw", "notes": ""}}
    save(vpath1, "pw", data, params=FAST_PARAMS)
    save(vpath2, "pw", data, params=FAST_PARAMS)
    assert vpath1.read_bytes() != vpath2.read_bytes()


def test_init_refuses_overwrite_without_force(tmp_path: Path):
    vpath = tmp_path / "existing.vlt"
    save(vpath, "pw", {}, params=FAST_PARAMS)
    rc = cli_main(["--vault", str(vpath), "init"])
    assert rc == 1


def test_delete_entry():
    data = {}
    add_entry(data, "a", "u", "p")
    assert delete_entry(data, "a") is True
    assert delete_entry(data, "a") is False


def test_generate_password_and_clipboard_autoclear():
    passwords = {generate_password(20) for _ in range(10)}
    assert len(passwords) == 10
    assert all(len(p) == 20 for p in passwords)

    clip_state = {"val": ""}
    ok = copy_to_clipboard("s3cr3t!", clear_after=0.05, setter=lambda v: clip_state.__setitem__("val", v))
    assert ok is True
    assert clip_state["val"] == "s3cr3t!"
    time.sleep(0.12)
    assert clip_state["val"] == ""
