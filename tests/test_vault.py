"""Tests for the encrypted password vault."""

import math
import os
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import cli as cli_mod
from cli import (
    _detect_clipboard_commands,
    copy_to_clipboard,
    generate_password,
    main as cli_main,
    prompt_new_master_password,
    validate_clear_after,
)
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
from vault import (
    HEADER_FMT,
    HEADER_SIZE,
    MAGIC,
    VERSION,
    VaultFormatError,
    VaultSession,
    VaultState,
    VaultStateError,
    WrongPasswordError,
    add_entry,
    delete_entry,
    get_entry,
    list_entries,
    load,
    load_with_params,
    save,
)

FAST_PARAMS = Argon2Params(time_cost=1, memory_cost=8192, parallelism=1)
CUSTOM_PARAMS = Argon2Params(time_cost=2, memory_cost=16384, parallelism=2)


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


def test_malformed_argon2_header_and_tightened_dos_caps(tmp_path: Path):
    vpath = tmp_path / "dos.vlt"
    save(vpath, "master123", {"k": {"username": "u", "password": "p", "notes": ""}}, params=FAST_PARAMS)
    orig = vpath.read_bytes()

    bad_headers = [
        (0, 8192, 1),  # zero time_cost
        (MAX_TIME_COST + 1, 8192, 1),  # exceeds tightened time_cost cap (16)
        (1, MAX_MEMORY_COST_KIB + 1, 1),  # exceeds tightened 512 MiB cap
        (1, 8192, MAX_PARALLELISM + 1),  # exceeds parallelism cap
        (1, 4, 1),  # memory_cost < 8 * parallelism
    ]
    for tc, mc, par in bad_headers:
        raw = bytearray(orig)
        raw[:HEADER_SIZE] = struct.pack(HEADER_FMT, MAGIC, VERSION, tc, mc, par)
        vpath.write_bytes(bytes(raw))
        with pytest.raises(VaultFormatError, match="Malformed Argon2 header"):
            load(vpath, "master123")


def test_vault_format_errors(tmp_path: Path):
    # Too short
    short = tmp_path / "short.vlt"
    short.write_bytes(b"VLT1")
    with pytest.raises(VaultFormatError, match="too short"):
        load(short, "pw")

    # Bad magic
    vpath = tmp_path / "valid.vlt"
    save(vpath, "pw", {"a": {"username": "u", "password": "p", "notes": ""}}, params=FAST_PARAMS)
    raw = bytearray(vpath.read_bytes())

    bad_magic = tmp_path / "bad_magic.vlt"
    bm = bytearray(raw)
    bm[:4] = b"NOPE"
    bad_magic.write_bytes(bytes(bm))
    with pytest.raises(VaultFormatError, match="magic"):
        load(bad_magic, "pw")

    # Bad version
    bad_ver = tmp_path / "bad_ver.vlt"
    bv = bytearray(raw)
    bv[:HEADER_SIZE] = struct.pack(HEADER_FMT, MAGIC, 99, 1, 8192, 1)
    bad_ver.write_bytes(bytes(bv))
    with pytest.raises(VaultFormatError, match="Unsupported vault version"):
        load(bad_ver, "pw")

    # Valid crypto but non-JSON plaintext
    salt = os.urandom(SALT_LEN)
    header = struct.pack(HEADER_FMT, MAGIC, VERSION, 1, 8192, 1)
    aad = header + salt
    key = derive_key("pw", salt, FAST_PARAMS)
    nonce, ct = encrypt(b"not-json{{{", key, associated_data=aad)
    bad_json = tmp_path / "bad_json.vlt"
    bad_json.write_bytes(aad + nonce + ct)
    with pytest.raises(VaultFormatError, match="valid JSON"):
        load(bad_json, "pw")

    # Valid crypto, valid JSON, but root is list not dict
    nonce2, ct2 = encrypt(b"[1, 2, 3]", key, associated_data=aad)
    non_dict = tmp_path / "non_dict.vlt"
    non_dict.write_bytes(aad + nonce2 + ct2)
    with pytest.raises(VaultFormatError, match="JSON object"):
        load(non_dict, "pw")


def test_save_closes_fd_if_fchmod_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    vpath = tmp_path / "fail.vlt"
    closed_fds: list[int] = []
    real_close = os.close

    def tracking_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def boom_fchmod(fd: int, mode: int) -> None:
        raise OSError("fchmod failed")

    monkeypatch.setattr(os, "fchmod", boom_fchmod)
    monkeypatch.setattr(os, "close", tracking_close)

    with pytest.raises(OSError, match="fchmod failed"):
        save(vpath, "pw", {}, params=FAST_PARAMS)

    assert len(closed_fds) == 1
    assert list(tmp_path.glob(".vault_*")) == []


def test_saving_twice_produces_different_ciphertexts(tmp_path: Path):
    vpath1 = tmp_path / "v1.vlt"
    vpath2 = tmp_path / "v2.vlt"
    data = {"email": {"username": "bob", "password": "pw", "notes": ""}}
    save(vpath1, "pw", data, params=FAST_PARAMS)
    save(vpath2, "pw", data, params=FAST_PARAMS)
    assert vpath1.read_bytes() != vpath2.read_bytes()


def test_vault_session_fsm_and_kdf_preservation(tmp_path: Path):
    vpath = tmp_path / "fsm.vlt"
    session = VaultSession(vpath)
    assert session.state is VaultState.LOCKED

    with pytest.raises(VaultStateError):
        session.list()
    with pytest.raises(VaultStateError):
        session.add("x", "u", "p")
    with pytest.raises(VaultStateError):
        session.save()
    with pytest.raises(VaultStateError):
        session.lock()

    with pytest.raises(ValueError, match="empty"):
        session.initialize("", params=CUSTOM_PARAMS)
    assert session.state is VaultState.LOCKED

    session.initialize("master-secret", params=CUSTOM_PARAMS)
    assert session.state is VaultState.UNLOCKED
    assert session.params == CUSTOM_PARAMS

    with pytest.raises(VaultStateError):
        session.unlock("master-secret")

    session.add("gh", "alice", "tok123", "work")
    assert session.state is VaultState.DIRTY
    assert session.get("gh")["username"] == "alice"
    assert session.list() == ["gh"]

    session.save()
    assert session.state is VaultState.UNLOCKED

    # Delete transitions UNLOCKED -> DIRTY, missing delete keeps UNLOCKED
    assert session.delete("nonexistent") is False
    assert session.state is VaultState.UNLOCKED
    assert session.delete("gh") is True
    assert session.state is VaultState.DIRTY

    # Lock from DIRTY discards unsaved changes and zeroizes master buffer
    master_buf_ref = session._master_buf
    session.lock()
    assert session.state is VaultState.LOCKED
    assert master_buf_ref == bytearray(len(master_buf_ref))

    # Re-unlock verifies previous saved state and preserved CUSTOM_PARAMS
    with VaultSession(vpath) as s2:
        s2.unlock("master-secret")
        assert s2.state is VaultState.UNLOCKED
        assert s2.params == CUSTOM_PARAMS
        assert s2.list() == ["gh"]
        s2.delete("gh")
        s2.save()
    assert s2.state is VaultState.LOCKED

    _, final_params = load_with_params(vpath, "master-secret")
    assert final_params == CUSTOM_PARAMS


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


def test_detect_clipboard_respects_display_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.setattr(cli_mod.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert _detect_clipboard_commands() is None

    monkeypatch.setenv("DISPLAY", ":0")
    cmds = _detect_clipboard_commands()
    assert cmds is not None and cmds[0][0] == "xclip"

    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    cmds = _detect_clipboard_commands()
    assert cmds is not None and cmds[0][0] == "wl-copy"


def test_copy_to_clipboard_handles_subprocess_failure_and_invalid_delay(monkeypatch: pytest.MonkeyPatch):
    for bad in (0, -1.0, math.nan, math.inf, -math.inf, True):
        with pytest.raises(ValueError):
            validate_clear_after(bad)
        with pytest.raises(ValueError):
            copy_to_clipboard("secret", clear_after=bad)

    monkeypatch.setattr(cli_mod, "_detect_clipboard_commands", lambda: (["wl-copy"], ["wl-copy", "--clear"]))

    def fail_run(*args, **kwargs):
        assert kwargs.get("stdout") == subprocess.DEVNULL
        assert kwargs.get("stderr") == subprocess.DEVNULL
        raise subprocess.CalledProcessError(1, "wl-copy")

    monkeypatch.setattr(cli_mod.subprocess, "run", fail_run)
    assert copy_to_clipboard("secret", clear_after=5.0) is False

    def fail_os(*args, **kwargs):
        raise OSError("not executable")

    monkeypatch.setattr(cli_mod.subprocess, "run", fail_os)
    assert copy_to_clipboard("secret", clear_after=5.0) is False


def test_prompt_new_master_password_validation():
    with pytest.raises(ValueError, match="empty"):
        prompt_new_master_password(prompt_fn=lambda _: "")

    answers = iter(["pass1", "pass2"])
    with pytest.raises(ValueError, match="do not match"):
        prompt_new_master_password(prompt_fn=lambda _: next(answers))

    answers_ok = iter(["strongpass", "strongpass"])
    assert prompt_new_master_password(prompt_fn=lambda _: next(answers_ok)) == "strongpass"


def test_cli_init_add_get_copy_failure_list_delete_gen_and_kdf_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    # gen valid & invalid
    assert cli_main(["gen", "--length", "16"]) == 0
    out = capsys.readouterr().out.strip()
    assert len(out) == 16
    assert cli_main(["gen", "--length", "4"]) == 1
    assert "at least 8" in capsys.readouterr().err

    vpath = tmp_path / "cli.vlt"

    # init rejects empty password
    rc = cli_main(["--vault", str(vpath), "init"], prompt_fn=lambda _: "")
    assert rc == 1
    assert "empty" in capsys.readouterr().err
    assert not vpath.exists()

    # init rejects mismatched confirmation
    mismatch = iter(["pw1", "pw2"])
    rc = cli_main(["--vault", str(vpath), "init"], prompt_fn=lambda _: next(mismatch))
    assert rc == 1
    assert "do not match" in capsys.readouterr().err
    assert not vpath.exists()

    # init succeeds with matching confirmation (use fast params via monkeypatch for test speed)
    save(vpath, "masterpw", {}, params=CUSTOM_PARAMS)
    # init refuses overwrite without --force
    assert cli_main(["--vault", str(vpath), "init"], prompt_fn=lambda _: "masterpw") == 1
    capsys.readouterr()

    # init --force works
    vpath2 = tmp_path / "cli_init.vlt"
    ok_init = iter(["initpw", "initpw"])
    assert cli_main(["--vault", str(vpath2), "init"], prompt_fn=lambda _: next(ok_init)) == 0
    assert "Initialized vault" in capsys.readouterr().out
    assert vpath2.exists()

    # add entry to CUSTOM_PARAMS vault and verify KDF params preserved
    add_prompts = iter(["masterpw", "my-entry-secret"])
    rc = cli_main(
        ["--vault", str(vpath), "add", "github", "--username", "alice", "--notes", "work"],
        prompt_fn=lambda _: next(add_prompts),
    )
    assert rc == 0
    assert "Saved 'github'" in capsys.readouterr().out
    _, params_after_add = load_with_params(vpath, "masterpw")
    assert params_after_add == CUSTOM_PARAMS

    # add with blank entry password generates one automatically
    add_gen_prompts = iter(["masterpw", ""])
    rc = cli_main(
        ["--vault", str(vpath), "add", "gitlab", "--username", "bob"],
        prompt_fn=lambda _: next(add_gen_prompts),
    )
    assert rc == 0
    assert "Generated random password" in capsys.readouterr().out

    # list
    rc = cli_main(["--vault", str(vpath), "list"], prompt_fn=lambda _: "masterpw")
    assert rc == 0
    assert capsys.readouterr().out.splitlines() == ["github", "gitlab"]

    # get without --copy prints password
    rc = cli_main(["--vault", str(vpath), "get", "github"], prompt_fn=lambda _: "masterpw")
    assert rc == 0
    get_out = capsys.readouterr().out
    assert "Username: alice" in get_out
    assert "Password: my-entry-secret" in get_out
    assert "Notes: work" in get_out

    # get --copy with invalid --clear-after fails fast
    for bad_arg in ("0", "-5", "nan", "inf"):
        rc = cli_main(
            ["--vault", str(vpath), "get", "github", "--copy", "--clear-after", bad_arg],
            prompt_fn=lambda _: "masterpw",
        )
        assert rc == 1
        assert "clear-after" in capsys.readouterr().err

    # get --copy failure NEVER prints plaintext password to stdout
    monkeypatch.setattr(cli_mod, "copy_to_clipboard", lambda text, clear_after=15.0: False)
    rc = cli_main(
        ["--vault", str(vpath), "get", "github", "--copy"],
        prompt_fn=lambda _: "masterpw",
    )
    assert rc == 1
    captured = capsys.readouterr()
    assert "my-entry-secret" not in captured.out
    assert "my-entry-secret" not in captured.err
    assert "Clipboard" in captured.err

    # get --copy success prints confirmation, not plaintext password
    copied: list[str] = []
    monkeypatch.setattr(
        cli_mod,
        "copy_to_clipboard",
        lambda text, clear_after=15.0: (copied.append(text), True)[1],
    )
    rc = cli_main(
        ["--vault", str(vpath), "get", "github", "--copy", "--clear-after", "5"],
        prompt_fn=lambda _: "masterpw",
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert copied == ["my-entry-secret"]
    assert "my-entry-secret" not in captured.out
    assert "copied to clipboard" in captured.out

    # delete existing preserves CUSTOM_PARAMS; deleting missing returns 1
    rc = cli_main(["--vault", str(vpath), "delete", "gitlab"], prompt_fn=lambda _: "masterpw")
    assert rc == 0
    assert "Deleted 'gitlab'" in capsys.readouterr().out
    _, params_after_del = load_with_params(vpath, "masterpw")
    assert params_after_del == CUSTOM_PARAMS

    rc = cli_main(["--vault", str(vpath), "delete", "missing"], prompt_fn=lambda _: "masterpw")
    assert rc == 1
    assert "not found" in capsys.readouterr().err
