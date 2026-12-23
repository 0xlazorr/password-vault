"""Command-line interface for the encrypted password vault."""

import argparse
import getpass
import secrets
import shutil
import string
import subprocess
import sys
import threading
from pathlib import Path
from typing import Callable

from vault import (
    VaultError,
    add_entry,
    delete_entry,
    get_entry,
    list_entries,
    load,
    save,
)

DEFAULT_VAULT = "vault.vlt"


def generate_password(length: int = 20) -> str:
    """Generate a cryptographically random password."""
    if length < 8:
        raise ValueError("Password length must be at least 8")
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _detect_clipboard_commands() -> tuple[list[str], list[str]] | None:
    if shutil.which("wl-copy"):
        return ["wl-copy"], ["wl-copy", "--clear"]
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
    if setter is not None:
        setter(text)
        timer = threading.Timer(clear_after, lambda: setter(""))
        timer.daemon = True
        timer.start()
        return True

    cmds = _detect_clipboard_commands()
    if cmds is None:
        return False

    copy_cmd, clear_cmd = cmds
    subprocess.run(copy_cmd, input=text.encode("utf-8"), check=True)

    # Detached cleaner carries no secret data in argv or environment.
    cleaner_code = (
        "import subprocess, sys, time; "
        f"time.sleep({float(clear_after)!r}); "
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
    return True


def main(argv: list[str] | None = None) -> int:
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

    if args.cmd == "gen":
        try:
            print(generate_password(args.length))
            return 0
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    vault_path = Path(args.vault)
    if args.cmd == "init" and vault_path.exists() and not args.force:
        print(f"Error: Vault already exists at {vault_path} (use --force to overwrite)", file=sys.stderr)
        return 1

    master = getpass.getpass("Master password: ")

    try:
        if args.cmd == "init":
            save(vault_path, master, {})
            print(f"Initialized vault at {vault_path}")
            return 0

        data = load(vault_path, master)

        if args.cmd == "add":
            entry_pw = getpass.getpass("Entry password (leave blank to generate): ")
            if not entry_pw:
                entry_pw = generate_password()
                print("Generated random password.")
            add_entry(data, args.name, args.username, entry_pw, args.notes)
            save(vault_path, master, data)
            print(f"Saved '{args.name}'.")
        elif args.cmd == "get":
            entry = get_entry(data, args.name)
            if not entry:
                print(f"Entry '{args.name}' not found.", file=sys.stderr)
                return 1
            print(f"Username: {entry['username']}")
            if args.copy and copy_to_clipboard(entry["password"], clear_after=args.clear_after):
                print(f"Password copied to clipboard (auto-clearing in {args.clear_after:g}s).")
            else:
                print(f"Password: {entry['password']}")
            if entry.get("notes"):
                print(f"Notes: {entry['notes']}")
        elif args.cmd == "list":
            for name in list_entries(data):
                print(name)
        elif args.cmd == "delete":
            if delete_entry(data, args.name):
                save(vault_path, master, data)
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
