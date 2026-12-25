"""Command-line interface for the encrypted password vault."""

import argparse
import getpass
import math
import os
import secrets
import shutil
import string
import subprocess
import sys
import threading
from pathlib import Path
from typing import Callable

from crypto import zeroize
from vault import VaultError, VaultSession

DEFAULT_VAULT = "vault.vlt"


def generate_password(length: int = 20) -> str:
    """Generate a cryptographically random password."""
    if length < 8:
        raise ValueError("Password length must be at least 8")
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def validate_clear_after(clear_after: float) -> float:
    """Validate that clear_after is a finite positive number."""
    if isinstance(clear_after, bool) or not isinstance(clear_after, (int, float)):
        raise ValueError("--clear-after must be a positive finite number")
    value = float(clear_after)
    if not (math.isfinite(value) and value > 0):
        raise ValueError("--clear-after must be a positive finite number")
    return value


def prompt_new_master_password(
    prompt_fn: Callable[[str], str] | None = None,
) -> str:
    """Prompt for and confirm a non-empty master password."""
    ask = prompt_fn if prompt_fn is not None else getpass.getpass
    master = ask("Master password: ")
    if not master:
        raise ValueError("Master password must not be empty")
    confirm = ask("Confirm master password: ")
    if master != confirm:
        raise ValueError("Master passwords do not match")
    return master


def _detect_clipboard_commands() -> tuple[list[str], list[str]] | None:
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        return ["wl-copy"], ["wl-copy", "--clear"]
    if os.environ.get("DISPLAY"):
        if shutil.which("xclip"):
            return ["xclip", "-selection", "clipboard"], ["xclip", "-selection", "clipboard", "-i"]
        if shutil.which("xsel"):
            return ["xsel", "--clipboard", "--input"], ["xsel", "--clipboard", "--clear"]
    return None


def copy_to_clipboard(
    text: str,
    clear_after: float = 15.0,
    setter: Callable[[str], None] | None = None,
) -> bool:
    """Copy text to clipboard and schedule clearing after clear_after seconds.

    When running without a custom setter, spawns a detached background process to
    clear the clipboard so exiting the CLI does not cancel the clear timer. Never
    passes secrets in command-line arguments.
    """
    delay = validate_clear_after(clear_after)

    if setter is not None:
        setter(text)
        timer = threading.Timer(delay, lambda: setter(""))
        timer.daemon = True
        timer.start()
        return True

    cmds = _detect_clipboard_commands()
    if cmds is None:
        return False

    copy_cmd, clear_cmd = cmds
    payload = bytearray(text.encode("utf-8"))
    try:
        subprocess.run(
            copy_cmd,
            input=bytes(payload),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # Detached cleaner carries no secret data in argv or environment.
        cleaner_code = (
            "import subprocess, time; "
            f"time.sleep({delay!r}); "
            f"subprocess.run({clear_cmd!r}, input=b'', check=False, "
            "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)"
        )
        subprocess.Popen(
            [sys.executable, "-c", cleaner_code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except (subprocess.CalledProcessError, OSError):
        return False
    finally:
        zeroize(payload)
    return True


def main(
    argv: list[str] | None = None,
    prompt_fn: Callable[[str], str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description="Encrypted CLI Password Vault")
    parser.add_argument("--vault", default=DEFAULT_VAULT, help="Path to vault file")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Create a new empty vault")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing vault")

    p_add = sub.add_parser("add", help="Add or update an entry")
    p_add.add_argument("name")
    p_add.add_argument("--username", required=True)
    p_add.add_argument("--notes", default="")

    p_get = sub.add_parser("get", help="Retrieve an entry")
    p_get.add_argument("name")
    p_get.add_argument("--copy", action="store_true", help="Copy password to clipboard")
    p_get.add_argument("--clear-after", type=float, default=15.0)

    sub.add_parser("list", help="List entry names")

    p_del = sub.add_parser("delete", help="Delete an entry")
    p_del.add_argument("name")

    p_gen = sub.add_parser("gen", help="Generate a random password")
    p_gen.add_argument("--length", type=int, default=20)

    args = parser.parse_args(argv)
    ask = prompt_fn if prompt_fn is not None else getpass.getpass

    if args.cmd == "gen":
        try:
            print(generate_password(args.length))
            return 0
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    if args.cmd == "get" and args.copy:
        try:
            validate_clear_after(args.clear_after)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    vault_path = Path(args.vault)
    if args.cmd == "init" and vault_path.exists() and not args.force:
        print(f"Error: Vault already exists at {vault_path} (use --force to overwrite)", file=sys.stderr)
        return 1

    try:
        with VaultSession(vault_path) as session:
            if args.cmd == "init":
                master = prompt_new_master_password(prompt_fn=ask)
                session.initialize(master)
                print(f"Initialized vault at {vault_path}")
                return 0

            master = ask("Master password: ")
            session.unlock(master)

            if args.cmd == "add":
                entry_pw = ask("Entry password (leave blank to generate): ")
                if not entry_pw:
                    entry_pw = generate_password()
                    print("Generated random password.")
                session.add(args.name, args.username, entry_pw, args.notes)
                session.save()
                print(f"Saved '{args.name}'.")
            elif args.cmd == "get":
                entry = session.get(args.name)
                if not entry:
                    print(f"Entry '{args.name}' not found.", file=sys.stderr)
                    return 1
                if args.copy:
                    if not copy_to_clipboard(entry["password"], clear_after=args.clear_after):
                        print(
                            "Error: Clipboard utility unavailable or failed; password not displayed.",
                            file=sys.stderr,
                        )
                        return 1
                    print(f"Username: {entry['username']}")
                    print(f"Password copied to clipboard (auto-clearing in {args.clear_after:g}s).")
                else:
                    print(f"Username: {entry['username']}")
                    print(f"Password: {entry['password']}")
                if entry.get("notes"):
                    print(f"Notes: {entry['notes']}")
            elif args.cmd == "list":
                for name in session.list():
                    print(name)
            elif args.cmd == "delete":
                if session.delete(args.name):
                    session.save()
                    print(f"Deleted '{args.name}'.")
                else:
                    print(f"Entry '{args.name}' not found.", file=sys.stderr)
                    return 1
    except (VaultError, FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
