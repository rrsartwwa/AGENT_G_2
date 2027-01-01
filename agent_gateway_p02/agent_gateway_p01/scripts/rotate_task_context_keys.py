"""CLI helper for zero-downtime Ed25519 task-context keyring rotation."""
from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def generate_keypair() -> tuple[str, str]:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return private_pem, public_pem


def _atomic_write_json(path: Path, data: dict, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def cmd_init(signing_file: Path, public_file: Path, kid: str) -> None:
    priv, pub = generate_keypair()
    _atomic_write_json(signing_file, {"active_kid": kid, "keys": {kid: priv}}, 0o600)
    _atomic_write_json(public_file, {"keys": {kid: pub}}, 0o644)


def cmd_stage(signing_file: Path, public_file: Path, kid: str) -> None:
    signing = _read_json(signing_file)
    public = _read_json(public_file)
    pub_keys = public.get("keys", public)
    if kid in signing["keys"] or kid in pub_keys:
        raise ValueError(f"Key id already exists: {kid}")
    priv, pub = generate_keypair()
    signing["keys"][kid] = priv
    pub_keys[kid] = pub
    _atomic_write_json(signing_file, signing, 0o600)
    _atomic_write_json(public_file, {"keys": pub_keys}, 0o644)


def cmd_activate(signing_file: Path, kid: str) -> None:
    signing = _read_json(signing_file)
    if kid not in signing["keys"]:
        raise ValueError(f"Key id not found in signing keyring: {kid}")
    signing["active_kid"] = kid
    _atomic_write_json(signing_file, signing, 0o600)


def cmd_retire(signing_file: Path, public_file: Path, kid: str) -> None:
    signing = _read_json(signing_file)
    public = _read_json(public_file)
    pub_keys = public.get("keys", public)
    if signing.get("active_kid") == kid:
        raise ValueError(f"Cannot retire active key id: {kid}")
    signing["keys"].pop(kid, None)
    pub_keys.pop(kid, None)
    if not signing["keys"] or not pub_keys:
        raise ValueError("Cannot retire the last remaining key")
    _atomic_write_json(signing_file, signing, 0o600)
    _atomic_write_json(public_file, {"keys": pub_keys}, 0o644)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage Ed25519 task-context keyring files.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--signing-file", type=Path, required=True)
    p_init.add_argument("--public-file", type=Path, required=True)
    p_init.add_argument("--kid", required=True)

    p_stage = sub.add_parser("stage")
    p_stage.add_argument("--signing-file", type=Path, required=True)
    p_stage.add_argument("--public-file", type=Path, required=True)
    p_stage.add_argument("--kid", required=True)

    p_activate = sub.add_parser("activate")
    p_activate.add_argument("--signing-file", type=Path, required=True)
    p_activate.add_argument("--kid", required=True)

    p_retire = sub.add_parser("retire")
    p_retire.add_argument("--signing-file", type=Path, required=True)
    p_retire.add_argument("--public-file", type=Path, required=True)
    p_retire.add_argument("--kid", required=True)

    args = parser.parse_args(argv)
    if args.command == "init":
        cmd_init(args.signing_file, args.public_file, args.kid)
    elif args.command == "stage":
        cmd_stage(args.signing_file, args.public_file, args.kid)
    elif args.command == "activate":
        cmd_activate(args.signing_file, args.kid)
    elif args.command == "retire":
        cmd_retire(args.signing_file, args.public_file, args.kid)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
