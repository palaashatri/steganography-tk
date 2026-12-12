"""Password-only image embedding with no readable header (``lsb-secure``).

Layout in the carrier:

* 16 random salt bytes in the first 128 least significant bits.
* Everything else at password-derived positions among the remaining channels:
  an encrypted 6-byte header (version, flags, length) with its GCM tag, then the
  encrypted payload with its tag.

The salt is indistinguishable from noise and nothing else is readable without
the password, so there is no signature to search for. This does not make the
changes statistically undetectable.

PBKDF2-SHA256 gives a master key; HKDF splits it into the AES-GCM key, the two
nonces and the key for the position stream (AES-CTR). All are unique per message
because the salt is.
"""

from __future__ import annotations

import os

import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from PIL import Image

from .core import (
    FLAG_ENCRYPTED,
    PBKDF2_ITERATIONS,
    _prepare_plaintext,
    derive_key,
    open_plaintext,
    validate_expiry,
    write_lsbs,
)

FORMAT_VERSION = 4
SALT_LEN = 16
_SALT_BITS = SALT_LEN * 8
_TAG_LEN = 16
_HEADER_LEN = 6
_SEALED_HEADER_LEN = _HEADER_LEN + _TAG_LEN
OVERHEAD_BYTES = SALT_LEN + _SEALED_HEADER_LEN + _TAG_LEN
_NOT_FOUND = (
    "Password is incorrect or the embedded payload was modified, "
    "or this image holds no lsb-secure payload"
)


def capacity_bytes(image: Image.Image) -> int:
    """Largest prepared payload (after compression and metadata) that fits."""
    return (image.width * image.height * 3 - _SALT_BITS) // 8 - (
        OVERHEAD_BYTES - SALT_LEN
    )


def _derive(password: str, salt: bytes) -> tuple[AESGCM, bytes, bytes, bytes]:
    master = derive_key(password, salt, PBKDF2_ITERATIONS)
    material = HKDFExpand(
        algorithm=hashes.SHA256(), length=88, info=b"stego-image-v4"
    ).derive(master)
    return (
        AESGCM(material[:32]),
        material[32:44],
        material[44:56],
        material[56:88],
    )


_WORDS_PER_BLOCK = 1 << 18


def _positions(channel_count: int, stream_key: bytes, count: int) -> np.ndarray:
    """First ``count`` distinct positions drawn from the AES-CTR stream.

    Each 32-bit word below the largest multiple of the range gives a candidate
    (rejection sampling, so there is no modulo bias); repeats are skipped. The
    order does not depend on ``count``, so a decoder can read the header first.
    """
    usable = channel_count - _SALT_BITS
    if not 0 <= count <= usable < 1 << 32:
        raise ValueError("Carrier size is not supported by the secure method")
    limit = (1 << 32) - (1 << 32) % usable
    encryptor = Cipher(algorithms.AES(stream_key), modes.CTR(bytes(16))).encryptor()
    seen = np.zeros(usable, dtype=bool)
    positions = np.empty(count, dtype=np.int64)
    filled = 0
    while filled < count:
        block = encryptor.update(bytes(4 * _WORDS_PER_BLOCK))
        words = np.frombuffer(block, dtype="<u4").astype(np.int64)
        found = words[words < limit] % usable
        found = found[~seen[found]]
        _, first = np.unique(found, return_index=True)
        found = found[np.sort(first)]
        seen[found] = True
        take = min(found.size, count - filled)
        positions[filled : filled + take] = found[:take]
        filled += take
    return positions + _SALT_BITS


def embed(
    image: Image.Image,
    plaintext: bytes,
    password: str | None,
    *,
    compress: bool = False,
    metadata: dict | None = None,
    expires: str | None = None,
) -> Image.Image:
    if not password:
        raise ValueError("The lsb-secure method requires a password")
    validate_expiry(expires)
    prepared, flags = _prepare_plaintext(
        plaintext, compress=compress, metadata=metadata
    )
    flags |= FLAG_ENCRYPTED
    rgb = image if image.mode == "RGB" else image.convert("RGB")
    available = capacity_bytes(rgb)
    if len(prepared) > available:
        raise ValueError(
            f"Payload too large: need {len(prepared)} bytes but image can store "
            f"{max(available, 0)} bytes"
        )

    salt = os.urandom(SALT_LEN)
    cipher, header_nonce, body_nonce, stream_key = _derive(password, salt)
    header = bytes([FORMAT_VERSION, flags]) + len(prepared).to_bytes(4, "big")
    sealed_header = cipher.encrypt(header_nonce, header, salt)
    body = cipher.encrypt(body_nonce, prepared, sealed_header)
    scattered = np.unpackbits(np.frombuffer(sealed_header + body, dtype=np.uint8))

    channels = np.frombuffer(bytearray(rgb.tobytes()), dtype=np.uint8)
    # LSB matching; the direction does not need to be reproducible.
    adjustment = np.random.default_rng()
    positions = _positions(channels.size, stream_key, scattered.size)
    write_lsbs(
        channels,
        slice(0, _SALT_BITS),
        np.unpackbits(np.frombuffer(salt, dtype=np.uint8)),
        adjustment,
    )
    write_lsbs(channels, positions, scattered, adjustment)
    return Image.frombytes("RGB", rgb.size, channels.tobytes())


def extract(image: Image.Image, password: str | None) -> tuple[bytes, dict | None]:
    if not password:
        raise ValueError("Password required to decrypt payload")
    rgb = image if image.mode == "RGB" else image.convert("RGB")
    channels = np.frombuffer(rgb.tobytes(), dtype=np.uint8)
    header_bits = _SEALED_HEADER_LEN * 8
    if channels.size < _SALT_BITS + header_bits:
        raise ValueError(_NOT_FOUND)

    salt = np.packbits(channels[:_SALT_BITS] & 1).tobytes()
    cipher, header_nonce, body_nonce, stream_key = _derive(password, salt)

    def read(positions: np.ndarray) -> bytes:
        return np.packbits(channels[positions] & 1).tobytes()

    try:
        first = _positions(channels.size, stream_key, header_bits)
        sealed_header = read(first)
        header = cipher.decrypt(header_nonce, sealed_header, salt)
        length = int.from_bytes(header[2:6], "big")
        total_bits = header_bits + (length + _TAG_LEN) * 8
        if header[0] != FORMAT_VERSION or total_bits > channels.size - _SALT_BITS:
            raise ValueError(_NOT_FOUND)
        everything = _positions(channels.size, stream_key, total_bits)
        prepared = cipher.decrypt(
            body_nonce, read(everything[header_bits:]), sealed_header
        )
    except InvalidTag as exc:
        raise ValueError(_NOT_FOUND) from exc

    return open_plaintext(header[1], prepared)
