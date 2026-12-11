"""Encrypted key vault and plaintext option templates."""

from __future__ import annotations

import base64
import json
import os
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from stego import (
    DEFAULT_NONCE_LEN,
    DEFAULT_SALT_LEN,
    derive_key,
)
from stego.core import LEGACY_PBKDF2_ITERATIONS, PBKDF2_ITERATIONS


def load_encrypted_vault(path: str | Path, master_password: str) -> dict[str, str]:
    """Load a vault, returning an empty mapping only when no vault exists."""
    vault_path = Path(path)
    if not vault_path.exists():
        return {}
    data = json.loads(vault_path.read_text(encoding="utf-8"))
    salt = base64.b64decode(data["salt"])
    nonce = base64.b64decode(data["nonce"])
    ciphertext = base64.b64decode(data["ciphertext"])
    iterations = data.get("iterations", LEGACY_PBKDF2_ITERATIONS)
    if not isinstance(iterations, int) or not 1 <= iterations <= 10_000_000:
        raise ValueError("Vault has an invalid iteration count")
    key = derive_key(master_password, salt, iterations)
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, b"vault")
    payload = json.loads(plaintext.decode("utf-8"))
    if not isinstance(payload, dict) or not all(
        isinstance(name, str) and isinstance(value, str)
        for name, value in payload.items()
    ):
        raise ValueError("Vault contents must map key names to string values")
    return payload


_VAULT_THREAD_LOCK = threading.RLock()


@contextmanager
def _lock_encrypted_vault(path: Path) -> Iterator[None]:
    """Serialize vault updates across threads and application processes."""
    lock_path = path.resolve(strict=False).with_name(f".{path.name}.lock")
    with _VAULT_THREAD_LOCK, lock_path.open("a+b") as lock_file:
        if os.name == "nt":
            import msvcrt

            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"\0")
                lock_file.flush()
            lock_file.seek(0)
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
            return

        import fcntl

        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _write_encrypted_vault(
    vault_path: Path,
    master_password: str,
    payload: dict[str, str],
    original: bytes | None,
) -> None:
    salt = os.urandom(DEFAULT_SALT_LEN)
    nonce = os.urandom(DEFAULT_NONCE_LEN)
    key = derive_key(master_password, salt, PBKDF2_ITERATIONS)
    ciphertext = AESGCM(key).encrypt(
        nonce, json.dumps(payload, ensure_ascii=False).encode("utf-8"), b"vault"
    )
    data = {
        "iterations": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    serialized = json.dumps(data, indent=2).encode("utf-8")
    if original is None:
        # Exclusive creation prevents an uncoordinated writer from being clobbered.
        with vault_path.open("xb") as vault_file:
            vault_file.write(serialized)
        return
    if vault_path.read_bytes() != original:
        raise RuntimeError(
            "Vault changed while it was being saved; no update was written"
        )
    temporary_path = vault_path.with_name(
        f".{vault_path.name}.{os.urandom(8).hex()}.tmp"
    )
    try:
        with temporary_path.open("xb") as temporary_file:
            temporary_file.write(serialized)
        os.replace(temporary_path, vault_path)
    finally:
        temporary_path.unlink(missing_ok=True)


def save_encrypted_vault(
    path: str | Path, master_password: str, payload: dict[str, str]
) -> None:
    """Merge key updates after authenticating the latest vault contents."""
    if not all(
        isinstance(name, str) and isinstance(value, str)
        for name, value in payload.items()
    ):
        raise ValueError("Vault contents must map key names to string values")

    vault_path = Path(path).resolve(strict=False)
    with _lock_encrypted_vault(vault_path):
        original = vault_path.read_bytes() if vault_path.exists() else None
        existing = (
            load_encrypted_vault(vault_path, master_password)
            if original is not None
            else {}
        )
        existing.update(payload)
        _write_encrypted_vault(vault_path, master_password, existing, original)


def _sanitize_plaintext_templates(
    templates: dict[str, dict[str, str]],
) -> dict[str, dict[str, str]]:
    """Drop credentials from plaintext template settings, including legacy fields."""
    return {
        name: {
            key: value
            for key, value in settings.items()
            if key not in {"prng_key", "password"}
        }
        for name, settings in templates.items()
        if isinstance(settings, dict)
    }


def load_plaintext_templates(path: str | Path) -> dict[str, dict[str, str]]:
    template_path = Path(path)
    if not template_path.exists():
        return {}
    templates = json.loads(template_path.read_text(encoding="utf-8"))
    if not isinstance(templates, dict):
        raise ValueError("Templates must be a JSON object")
    sanitized = _sanitize_plaintext_templates(templates)
    if sanitized != templates:
        save_plaintext_templates(template_path, sanitized)
    return sanitized


def save_plaintext_templates(
    path: str | Path, templates: dict[str, dict[str, str]]
) -> None:
    template_path = Path(path)
    sanitized = _sanitize_plaintext_templates(templates)
    template_path.write_text(json.dumps(sanitized, indent=2), encoding="utf-8")


def template_values_for_load(settings: dict[str, str]) -> dict[str, str | bool]:
    """Load non-secret template options and always clear any legacy key field."""
    return {
        "method": settings.get("method", "lsb"),
        "prng_key": "",
        "compress": settings.get("compress", "False") == "True",
    }
