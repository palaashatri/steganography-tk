"""Core steganography operations - headers, encryption, bits, PRNG."""

from __future__ import annotations

import os
import random
import json
import hashlib
import zlib
import base64
import binascii
from array import array
from typing import Iterator, List, Sequence
from datetime import date, datetime, time, timezone
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import numpy as np
from PIL import Image

# Constants
MAGIC = b"STG1"
LEGACY_VERSION = 1
VERSION = 2
STREAMING_PRNG_VERSION = 3
# Encrypted envelopes written since the iteration count was raised. They have the
# same layout as versions 2 and 3; only the key derivation cost differs.
ENCRYPTED_VERSION = 5
ENCRYPTED_STREAMING_VERSION = 6
_ENCRYPTED_VERSION_FOR_LAYOUT = {
    VERSION: ENCRYPTED_VERSION,
    STREAMING_PRNG_VERSION: ENCRYPTED_STREAMING_VERSION,
}
_LAYOUT_FOR_ENCRYPTED_VERSION = {
    encrypted: layout for layout, encrypted in _ENCRYPTED_VERSION_FOR_LAYOUT.items()
}
SUPPORTED_VERSIONS = (
    LEGACY_VERSION,
    VERSION,
    STREAMING_PRNG_VERSION,
    ENCRYPTED_VERSION,
    ENCRYPTED_STREAMING_VERSION,
)
FLAG_ENCRYPTED = 0b0000_0001
FLAG_PRNG = 0b0000_0010
FLAG_LSB_MATCH = 0b0000_0100
FLAG_PAYLOAD_IMAGE = 0b0000_1000  # Payload is image data (MP3/MP4 only)
FLAG_PAYLOAD_TEXT = 0b0001_0000  # Payload is text/file data (MP3/MP4 only)
FLAG_PAYLOAD_MP3 = 0b0010_0000  # Payload is MP3 file (MP4 only)
FLAG_COMPRESSED = 0b0100_0000  # Payload is zlib-compressed
FLAG_META = 0b1000_0000  # Payload contains metadata header

AUDIO_EXT_LIST = [".mp3", ".wav", ".flac", ".m4a", ".aac", ".ogg", ".opus"]
VIDEO_EXT_LIST = [".mp4", ".mov", ".mkv", ".avi", ".webm", ".m4v"]
AUDIO_EXTS = set(AUDIO_EXT_LIST)
VIDEO_EXTS = set(VIDEO_EXT_LIST)
MP4_CONTAINER_EXTS = {".mp4", ".m4a", ".m4b", ".m4p", ".m4v", ".mov"}
TAGGED_AUDIO_EXTS = {".wav", ".flac", ".ogg", ".opus", ".aac"}
FFMPEG_VIDEO_EXTS = {".mkv", ".avi", ".webm"}

DEFAULT_SALT_LEN = 16
DEFAULT_NONCE_LEN = 12
PBKDF2_ITERATIONS = 600_000
LEGACY_PBKDF2_ITERATIONS = 200_000  # versions 1-3 and old key vaults
KEY_LEN = 32  # AES-256
MAX_METADATA_STEGO_BYTES = 1_000_000
MAX_DECOMPRESSED_PAYLOAD_BYTES = 64 * 1024 * 1024


def ensure_metadata_capacity(stego_data: bytes) -> None:
    """Reject metadata envelopes larger than the shared encoded-blob limit."""
    if len(stego_data) > MAX_METADATA_STEGO_BYTES:
        raise ValueError(
            "Visible metadata payload exceeds the 1,000,000-byte encoded limit"
        )


def decode_stego_base64(encoded: str | bytes) -> bytes:
    """Decode a metadata tag strictly, with a stable public error type."""
    max_encoded_len = 4 * ((MAX_METADATA_STEGO_BYTES + 2) // 3)
    if len(encoded) > max_encoded_len:
        raise ValueError("Embedded metadata payload exceeds the 1,000,000-byte limit")
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Embedded metadata is not valid base64") from exc
    if len(decoded) > MAX_METADATA_STEGO_BYTES:
        raise ValueError("Embedded metadata payload exceeds the 1,000,000-byte limit")
    return decoded


@dataclass
class StegoHeader:
    flags: int
    salt: bytes
    nonce: bytes
    payload_len: int
    version: int = VERSION

    @property
    def layout(self) -> int:
        """The envelope layout, independent of the key derivation cost."""
        return _LAYOUT_FOR_ENCRYPTED_VERSION.get(self.version, self.version)

    def to_bytes(self) -> bytes:
        salt_len = len(self.salt)
        nonce_len = len(self.nonce)
        header = bytearray()
        header += MAGIC
        header.append(self.version)
        header.append(self.flags)
        header.append(salt_len)
        header.append(nonce_len)
        header += self.payload_len.to_bytes(4, byteorder="big", signed=False)
        header += self.salt
        header += self.nonce
        return bytes(header)


def parse_header(raw: bytes) -> StegoHeader:
    if len(raw) < 12:
        raise ValueError("Header too short; not a valid stego payload")

    magic = raw[0:4]
    if magic != MAGIC:
        raise ValueError("Magic bytes mismatch; not a supported stego image")

    version = raw[4]
    if version not in SUPPORTED_VERSIONS:
        supported = ", ".join(str(value) for value in SUPPORTED_VERSIONS)
        raise ValueError(f"Unsupported version {version}; expected one of {supported}")

    flags = raw[5]
    salt_len = raw[6]
    nonce_len = raw[7]
    payload_len = int.from_bytes(raw[8:12], byteorder="big", signed=False)

    expected_len = 12 + salt_len + nonce_len
    if len(raw) < expected_len:
        raise ValueError("Header incomplete; missing salt or nonce bytes")

    salt = raw[12 : 12 + salt_len]
    nonce = raw[12 + salt_len : 12 + salt_len + nonce_len]
    if version in _LAYOUT_FOR_ENCRYPTED_VERSION and not flags & FLAG_ENCRYPTED:
        raise ValueError(f"Version {version} headers must be encrypted")
    if flags & FLAG_ENCRYPTED and version != LEGACY_VERSION:
        if salt_len != DEFAULT_SALT_LEN or nonce_len != DEFAULT_NONCE_LEN:
            raise ValueError(
                "Version 2 encrypted headers require a 16-byte salt and 12-byte nonce"
            )
    elif not flags & FLAG_ENCRYPTED and (salt_len or nonce_len):
        raise ValueError("Unencrypted headers must not contain salt or nonce bytes")
    return StegoHeader(
        flags=flags, salt=salt, nonce=nonce, payload_len=payload_len, version=version
    )


def kdf_iterations(version: int) -> int:
    """Return the PBKDF2 cost used by an encrypted envelope version."""
    if version in _LAYOUT_FOR_ENCRYPTED_VERSION:
        return PBKDF2_ITERATIONS
    return LEGACY_PBKDF2_ITERATIONS


def derive_key(
    password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS
) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def bytes_to_bits(data: bytes) -> List[int]:
    return [(byte >> shift) & 1 for byte in data for shift in range(7, -1, -1)]


def bits_to_bytes(bits: Sequence[int]) -> bytes:
    if len(bits) % 8 != 0:
        raise ValueError("Bit length must be a multiple of 8")
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for shift, bit in enumerate(bits[i : i + 8]):
            byte |= (bit & 1) << (7 - shift)
        out.append(byte)
    return bytes(out)


def flatten_channels(image: Image.Image) -> List[int]:
    if image.mode != "RGB":
        raise ValueError(f"Expected an RGB image, got {image.mode}")
    return list(image.tobytes())


def rebuild_image(channels: Sequence[int], size: tuple[int, int]) -> Image.Image:
    pixels = [tuple(channels[i : i + 3]) for i in range(0, len(channels), 3)]
    new_img = Image.new("RGB", size)
    new_img.putdata(pixels)
    return new_img


def embed_bits(base_image: Image.Image, bits: Sequence[int]) -> Image.Image:
    channels = flatten_channels(base_image)
    if len(bits) > len(channels):
        raise ValueError(
            f"Payload too large: need {len(bits)} bits but image only has {len(channels)} LSBs"
        )

    updated = channels.copy()
    for idx, bit in enumerate(bits):
        value = updated[idx]
        if (value & 1) != bit:
            updated[idx] = value ^ 1 if value != 0 else 1
    return rebuild_image(updated, base_image.size)


def _iter_bytes_bits(data: bytes) -> Iterator[int]:
    """Yield a byte string's bits in the format's most-significant-first order."""
    for byte in data:
        for shift in range(7, -1, -1):
            yield (byte >> shift) & 1


def _check_bit_capacity(image: Image.Image, bit_count: int) -> int:
    channel_count = image.width * image.height * 3
    if bit_count > channel_count:
        raise ValueError(
            f"Payload too large: need {bit_count} bits but image only has "
            f"{channel_count} LSBs"
        )
    return channel_count


def _channel_array(image: Image.Image) -> np.ndarray:
    """Return a writable flat uint8 copy of an RGB image's channels."""
    return np.frombuffer(bytearray(image.tobytes()), dtype=np.uint8)


def _image_from_channels(channels: np.ndarray, size: tuple[int, int]) -> Image.Image:
    return Image.frombytes("RGB", size, channels.tobytes())


def write_lsbs(
    channels: np.ndarray,
    positions: np.ndarray | slice,
    bits: np.ndarray,
    adjustment_rng: random.Random | None = None,
) -> None:
    """Set the least significant bits at ``positions``.

    Without ``adjustment_rng`` the bit is replaced. With it, a mismatched value
    moves by plus or minus one (LSB matching), drawing one number per interior
    value in payload order so that output matches earlier releases.
    """
    values = channels[positions]
    mismatched = np.nonzero((values & 1) != bits)[0]
    old = values[mismatched]
    if adjustment_rng is None:
        new = old ^ 1
    else:
        new = old.copy()
        new[old == 0] = 1
        new[old == 255] = 254
        interior = np.nonzero((old != 0) & (old != 255))[0]
        draw = adjustment_rng.random
        up = np.fromiter(
            (draw() < 0.5 for _ in range(interior.size)), bool, interior.size
        )
        new[interior] = np.where(up, old[interior] + 1, old[interior] - 1)
    values[mismatched] = new
    channels[positions] = values


def embed_bytes_lsb(base_image: Image.Image, data: bytes) -> Image.Image:
    """Embed bytes into sequential least significant bits."""
    image = base_image if base_image.mode == "RGB" else base_image.convert("RGB")
    bit_count = len(data) * 8
    _check_bit_capacity(image, bit_count)
    channels = _channel_array(image)
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))
    write_lsbs(channels, slice(0, bit_count), bits)
    return _image_from_channels(channels, image.size)


def _new_index_array(length: int) -> array:
    index_type = "I"
    if length > 1 << (8 * array(index_type).itemsize):
        index_type = "Q"
    return array(index_type, range(length))


def _permute_indices(length: int, rng: random.Random) -> array:
    """Return the legacy shuffle order in compact native storage.

    This is ``random.shuffle`` written out. Python does not promise that
    ``shuffle`` or ``randrange`` stay the same between versions, and existing
    images depend on this order, so only ``getrandbits`` is used.
    """
    idxs = _new_index_array(length)
    getrandbits = rng.getrandbits
    for i in range(length - 1, 0, -1):
        bits = (i + 1).bit_length()
        j = getrandbits(bits)
        while j > i:
            j = getrandbits(bits)
        idxs[i], idxs[j] = idxs[j], idxs[i]
    return idxs


def iter_prng_indices(
    length: int, rng: random.Random, count: int | None = None
) -> Iterator[int]:
    """Yield a deterministic permutation prefix with bounded auxiliary memory."""
    if length < 0:
        raise ValueError("Permutation length must not be negative")
    if count is None:
        count = length
    if count < 0 or count > length:
        raise ValueError("Permutation prefix length is outside the permutation")

    # Rejection sampling over getrandbits, matching what randrange produced for
    # existing files without depending on its implementation (see above).
    getrandbits = rng.getrandbits

    def below(limit: int) -> int:
        bits = limit.bit_length()
        value = getrandbits(bits)
        while value >= limit:
            value = getrandbits(bits)
        return value

    if count * 16 > length:
        indices = _new_index_array(length)
        for position in range(count):
            selected = position + below(length - position)
            indices[position], indices[selected] = indices[selected], indices[position]
            yield indices[position]
        return

    substitutions: dict[int, int] = {}
    for position in range(count):
        remaining = length - position
        selected_position = position + below(remaining)
        selected_index = substitutions.get(selected_position, selected_position)
        if selected_position != position:
            current_index = substitutions.get(position, position)
            substitutions[selected_position] = current_index
        substitutions.pop(position, None)
        yield selected_index


def make_rng(key: str) -> random.Random:
    # Deterministic seed from key using SHA-256
    seed = int.from_bytes(hashlib.sha256(key.encode("utf-8")).digest()[:8], "big")
    return random.Random(seed)


def prng_index_array(length: int, rng: random.Random, count: int) -> np.ndarray:
    """Materialise a streaming permutation prefix for vectorised access."""
    return np.fromiter(iter_prng_indices(length, rng, count), np.int64, count)


def _make_streaming_prng_rng(key: str, purpose: str) -> random.Random:
    """Use domain-separated deterministic streams for the v3 index permutation."""
    material = f"stego-image-v3\0{purpose}\0{key}".encode("utf-8")
    seed = int.from_bytes(hashlib.sha256(material).digest(), "big")
    return random.Random(seed)


def _embed_streaming(
    base_image: Image.Image, bits: np.ndarray, key: str, lsb_match: bool
) -> Image.Image:
    if not key:
        raise ValueError("PRNG key required for PRNG methods")
    image = base_image if base_image.mode == "RGB" else base_image.convert("RGB")
    channel_count = _check_bit_capacity(image, bits.size)
    positions = prng_index_array(
        channel_count, _make_streaming_prng_rng(key, "indices"), bits.size
    )
    channels = _channel_array(image)
    adjustment = _make_streaming_prng_rng(key, "lsb-match") if lsb_match else None
    write_lsbs(channels, positions, bits, adjustment)
    return _image_from_channels(channels, image.size)


def embed_bits_prng_streaming(
    base_image: Image.Image,
    bits: Sequence[int],
    key: str,
    lsb_match: bool = False,
) -> Image.Image:
    """Embed bits using a partial Fisher-Yates permutation and bounded state."""
    array_bits = np.fromiter((bit & 1 for bit in bits), np.uint8, len(bits))
    return _embed_streaming(base_image, array_bits, key, lsb_match)


def embed_bytes_prng_streaming(
    base_image: Image.Image,
    data: bytes,
    key: str,
    lsb_match: bool = False,
) -> Image.Image:
    """Embed bytes with a partial Fisher-Yates permutation and bounded state."""
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))
    return _embed_streaming(base_image, bits, key, lsb_match)


def embed_bits_prng(
    base_image: Image.Image,
    bits: Sequence[int],
    rng: random.Random,
    lsb_match: bool = False,
) -> Image.Image:
    if base_image.mode != "RGB":
        raise ValueError(f"Expected an RGB image, got {base_image.mode}")
    channel_count = _check_bit_capacity(base_image, len(bits))
    indices = _permute_indices(channel_count, rng)
    positions = np.frombuffer(indices, dtype=indices.typecode)[: len(bits)]
    channels = _channel_array(base_image)
    write_lsbs(
        channels,
        positions.astype(np.int64),
        np.asarray(bits, dtype=np.uint8),
        rng if lsb_match else None,
    )
    return _image_from_channels(channels, base_image.size)


def extract_bits(image: Image.Image, count: int) -> List[int]:
    channels = flatten_channels(image)
    if count > len(channels):
        raise ValueError(
            f"Requested {count} bits but image only has {len(channels)} LSBs"
        )
    return [(value & 1) for value in channels[:count]]


def extract_bits_prng(image: Image.Image, count: int, rng: random.Random) -> List[int]:
    channels = flatten_channels(image)
    if count > len(channels):
        raise ValueError(
            f"Requested {count} bits but image only has {len(channels)} LSBs"
        )
    indices = _permute_indices(len(channels), rng)
    return [(channels[idx] & 1) for idx in indices[:count]]


def max_payload_bytes(image: Image.Image) -> int:
    total_bits = image.size[0] * image.size[1] * 3
    return total_bits // 8


def build_aad(header: StegoHeader) -> bytes:
    """Return the complete serialized header used as v2 AES-GCM AAD."""
    return header.to_bytes()


def apply_metadata(plaintext: bytes, metadata: dict | None) -> tuple[bytes, int]:
    if not metadata:
        return plaintext, 0
    meta_bytes = json.dumps(metadata).encode("utf-8")
    if len(meta_bytes) > 1_000_000:
        raise ValueError("Metadata too large")
    payload = len(meta_bytes).to_bytes(4, byteorder="big") + meta_bytes + plaintext
    return payload, FLAG_META


def extract_metadata(plaintext: bytes) -> tuple[dict | None, bytes]:
    if len(plaintext) < 4:
        raise ValueError("Payload too short for metadata header")
    meta_len = int.from_bytes(plaintext[:4], byteorder="big")
    if meta_len < 0 or meta_len > len(plaintext) - 4:
        raise ValueError("Invalid metadata length")
    meta_bytes = plaintext[4 : 4 + meta_len]
    if meta_len:
        try:
            metadata = json.loads(meta_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Metadata must contain valid JSON") from exc
        if not isinstance(metadata, dict):
            raise ValueError("Metadata JSON must be an object")
    else:
        metadata = None
    return metadata, plaintext[4 + meta_len :]


def _is_placeholder_expiry(expires: str) -> bool:
    return expires.startswith("e.g.,") or expires.startswith("Optional")


def _parse_expiry(expires: str) -> datetime:
    """Parse an ISO value; a bare date stays valid through the end of that day."""
    try:
        return datetime.combine(date.fromisoformat(expires), time.max)
    except ValueError:
        return datetime.fromisoformat(expires)


def validate_expiry(expires: str | None) -> None:
    """Reject an expiry that decoding would silently ignore."""
    if not expires or _is_placeholder_expiry(expires):
        return
    try:
        _parse_expiry(expires)
    except ValueError as exc:
        raise ValueError(
            f"Invalid expiry {expires!r}; use YYYY-MM-DD or an ISO date and time"
        ) from exc


def check_expiration(metadata: dict | None) -> None:
    if not metadata:
        return
    expires = metadata.get("expires")
    if not expires:
        return

    # Skip invalid/placeholder expiration dates
    if not isinstance(expires, str):
        return
    if _is_placeholder_expiry(expires):
        return

    try:
        exp = _parse_expiry(expires)
    except ValueError:
        # Ignore invalid expiration formats instead of crashing
        # This allows decoding of data encoded with placeholder text
        return

    if exp.tzinfo is None:
        expired = datetime.now() > exp
    else:
        expired = datetime.now(timezone.utc) > exp.astimezone(timezone.utc)
    if expired:
        raise ValueError("Payload has expired")


_UNSAFE_NAME_CHARS = set('<>:"/\\|?*')


def safe_filename(name: object) -> str | None:
    """Reduce an untrusted stored name to a plain file name, or reject it."""
    if not isinstance(name, str):
        return None
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = "".join(
        char for char in base if char.isprintable() and char not in _UNSAFE_NAME_CHARS
    )
    # Truncate first, leaving room for the protective prefix, so the reserved-name
    # check sees the name that is actually returned.
    cleaned = cleaned.strip(" .")[-199:].strip(" .")
    if not cleaned:
        return None
    stem = cleaned.split(".", 1)[0].upper()
    if stem in {"CON", "PRN", "AUX", "NUL"} or (
        len(stem) == 4 and stem[:3] in {"COM", "LPT"} and stem[3].isdigit()
    ):
        cleaned = f"_{cleaned}"
    return cleaned


def build_metadata(
    comment: str | None, expires: str | None, filename: str | None = None
) -> dict | None:
    """Return the metadata block for an envelope, or None when it is empty."""
    name = safe_filename(filename) if filename else None
    if not (comment or expires or name):
        return None
    metadata = {"comment": comment or "", "expires": expires or ""}
    if name:
        metadata["filename"] = name
    return metadata


def _prepare_plaintext(
    plaintext: bytes, *, compress: bool, metadata: dict | None
) -> tuple[bytes, int]:
    """Apply metadata and compression in the same order used by encoding."""
    prepared, flags = apply_metadata(plaintext, metadata)
    if compress:
        if len(prepared) > MAX_DECOMPRESSED_PAYLOAD_BYTES:
            raise ValueError("Payload exceeds the 64 MiB compressed payload limit")
        prepared = zlib.compress(prepared)
        flags |= FLAG_COMPRESSED
    return prepared, flags


def max_input_payload_bytes(*, compress: bool, metadata: dict | None) -> int:
    """Bound source reads before compression and metadata envelope checks.

    The optional file name never lowers the bound: ``build_stego_payload`` drops
    it instead when it would push a payload over the limit.
    """
    if metadata and "filename" in metadata:
        metadata = {key: value for key, value in metadata.items() if key != "filename"}
        if not (metadata.get("comment") or metadata.get("expires")):
            metadata = None
    prepared_empty, _flags = apply_metadata(b"", metadata)
    if not compress:
        return MAX_METADATA_STEGO_BYTES
    return MAX_DECOMPRESSED_PAYLOAD_BYTES - len(prepared_empty)


def estimate_stego_payload_size(
    plaintext: bytes,
    *,
    encrypted: bool,
    compress: bool,
    metadata: dict | None,
) -> int:
    """Estimate the exact serialized envelope size without generating a key."""
    prepared, _flags = _prepare_plaintext(
        plaintext, compress=compress, metadata=metadata
    )
    header_size = 12 + (DEFAULT_SALT_LEN + DEFAULT_NONCE_LEN if encrypted else 0)
    encrypted_payload_size = 16 if encrypted else 0  # AES-GCM authentication tag
    return header_size + len(prepared) + encrypted_payload_size


def build_stego_payload(
    plaintext: bytes,
    flags: int,
    password: str | None,
    compress: bool,
    comment: str | None,
    expires: str | None,
    *,
    version: int = VERSION,
    filename: str | None = None,
    size_limit: int | None = None,
) -> tuple[bytes, int, bytes, bytes]:
    """Serialize an envelope.

    ``filename`` is a convenience: it is left out rather than letting it push the
    envelope past ``size_limit``.
    """
    if version not in (VERSION, STREAMING_PRNG_VERSION):
        raise ValueError(f"Unsupported output version: {version}")
    validate_expiry(expires)
    metadata = build_metadata(comment, expires, filename)
    if filename and metadata and "filename" in metadata:
        drop = False
        if compress:
            meta_len = len(json.dumps(metadata).encode("utf-8"))
            drop = 4 + meta_len + len(plaintext) > MAX_DECOMPRESSED_PAYLOAD_BYTES
        if not drop and size_limit is not None:
            size = estimate_stego_payload_size(
                plaintext,
                encrypted=bool(password),
                compress=compress,
                metadata=metadata,
            )
            drop = size > size_limit
        if drop:
            metadata = build_metadata(comment, expires)
    plaintext, payload_flags = _prepare_plaintext(
        plaintext, compress=compress, metadata=metadata
    )
    flags |= payload_flags

    salt = b""
    nonce = b""
    payload_bytes = plaintext
    if password:
        flags |= FLAG_ENCRYPTED
        version = _ENCRYPTED_VERSION_FOR_LAYOUT[version]
        salt = os.urandom(DEFAULT_SALT_LEN)
        nonce = os.urandom(DEFAULT_NONCE_LEN)
        key = derive_key(password, salt, kdf_iterations(version))
        header = StegoHeader(
            flags=flags,
            salt=salt,
            nonce=nonce,
            payload_len=len(plaintext) + 16,
            version=version,
        )
        payload_bytes = AESGCM(key).encrypt(nonce, plaintext, build_aad(header))
    else:
        header = StegoHeader(
            flags=flags,
            salt=salt,
            nonce=nonce,
            payload_len=len(payload_bytes),
            version=version,
        )

    return header.to_bytes() + payload_bytes, flags, salt, nonce


def parse_stego_payload(
    stego_data: bytes, password: str | None
) -> tuple[int, bytes, dict | None]:
    if len(stego_data) < 12:
        raise ValueError("Stego data too short")
    header_prefix = stego_data[:12]
    salt_len = header_prefix[6]
    nonce_len = header_prefix[7]
    extra_len = salt_len + nonce_len
    if len(stego_data) < 12 + extra_len:
        raise ValueError("Incomplete stego header")
    header = parse_header(stego_data[: 12 + extra_len])
    payload_start = 12 + extra_len
    payload_end = payload_start + header.payload_len
    if payload_end > len(stego_data):
        raise ValueError("Stego payload length is invalid")
    trailing = len(stego_data) - payload_end
    legacy_image_dimensions = (
        header.version == LEGACY_VERSION
        and bool(header.flags & FLAG_PAYLOAD_IMAGE)
        and trailing == 8
    )
    if trailing and not legacy_image_dimensions:
        raise ValueError("Stego payload length does not match serialized data")
    payload = stego_data[payload_start:payload_end]

    if header.flags & FLAG_ENCRYPTED:
        if not password:
            raise ValueError("Password required to decrypt payload")
        key = derive_key(password, header.salt, kdf_iterations(header.version))
        if header.version == LEGACY_VERSION:
            aad = (
                MAGIC
                + bytes([LEGACY_VERSION, header.flags])
                + header.salt
                + header.nonce
            )
        else:
            aad = build_aad(header)
        try:
            plaintext = AESGCM(key).decrypt(header.nonce, payload, aad)
        except InvalidTag as exc:
            raise ValueError(
                "Password is incorrect or the embedded payload was modified"
            ) from exc
    else:
        plaintext = payload

    plaintext, metadata = open_plaintext(header.flags, plaintext)
    return header.flags, plaintext, metadata


def open_plaintext(flags: int, plaintext: bytes) -> tuple[bytes, dict | None]:
    """Undo compression and metadata framing, enforcing limits and expiry."""
    if flags & FLAG_COMPRESSED:
        try:
            decompressor = zlib.decompressobj()
            plaintext = decompressor.decompress(
                plaintext, MAX_DECOMPRESSED_PAYLOAD_BYTES + 1
            )
            if len(plaintext) > MAX_DECOMPRESSED_PAYLOAD_BYTES:
                raise ValueError("Decompressed payload exceeds the 64 MiB limit")
            if decompressor.unconsumed_tail:
                raise ValueError("Decompressed payload exceeds the 64 MiB limit")
            if not decompressor.eof or decompressor.unused_data:
                raise ValueError("Compressed payload is incomplete or invalid")
        except zlib.error as exc:
            raise ValueError("Compressed payload could not be decompressed") from exc

    metadata = None
    if flags & FLAG_META:
        metadata, plaintext = extract_metadata(plaintext)
        check_expiration(metadata)

    return plaintext, metadata
