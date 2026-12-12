"""Image and lossless video-frame LSB embedding operations."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from PIL import Image, ImageOps
import imageio.v2 as imageio
import imageio_ffmpeg
import numpy as np

from .core import (
    MAX_DECOMPRESSED_PAYLOAD_BYTES,
    FLAG_LSB_MATCH,
    FLAG_PRNG,
    STREAMING_PRNG_VERSION,
    VERSION,
    StegoHeader,
    _make_streaming_prng_rng,
    _permute_indices,
    build_metadata,
    bytes_to_bits,
    embed_bytes_lsb,
    embed_bits_prng,
    embed_bytes_prng_streaming,
    prng_index_array,
    make_rng,
    parse_header,
    build_stego_payload,
    parse_stego_payload,
    estimate_stego_payload_size,
    FLAG_PAYLOAD_TEXT,
    max_input_payload_bytes,
)
from . import secure
from .utils import (
    ensure_output_differs_from_input,
    ensure_output_differs_from_payloads,
    read_bounded_file,
)

MAX_LEGACY_PRNG_CHANNELS = 32 * 1024 * 1024
PRNG_METHODS = ("lsb-prng", "lsb-match-prng")
SECURE_METHOD = "lsb-secure"
IMAGE_METHODS = ("lsb", *PRNG_METHODS, SECURE_METHOD)
_NO_PRNG_PAYLOAD = (
    "No payload found: the PRNG key or method is wrong, or this image holds no data"
)


def _open_image(path: str) -> Image.Image:
    try:
        image = Image.open(path)
        image.load()
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Image not found: {path}") from exc
    except OSError as exc:
        raise ValueError(f"Could not open image '{path}': {exc}") from exc
    return image


def load_image(path: str) -> Image.Image:
    """Load the RGB channels of a stego image exactly as stored."""
    return _open_image(path).convert("RGB")


def load_cover_image(path: str) -> Image.Image:
    """Load a cover upright (per EXIF), keeping any transparency."""
    image = ImageOps.exif_transpose(_open_image(path))
    transparent = "A" in image.getbands() or "transparency" in image.info
    return image.convert("RGBA" if transparent else "RGB")


def image_capacity_bytes(image: Image.Image) -> int:
    """Return whole bytes available in the image's RGB least significant bits."""
    return image.width * image.height * 3 // 8


def _require_output_suffix(path: str, suffix: str, mode: str) -> None:
    if Path(path).suffix.lower() != suffix:
        raise ValueError(f"{mode} output must use the {suffix.upper()} format")


def _keep_alpha(
    image: Image.Image, embed: Callable[[Image.Image], Image.Image]
) -> Image.Image:
    """Embed in RGB only and reattach the cover's alpha channel."""
    if image.mode != "RGBA":
        return embed(image)
    result = embed(image.convert("RGB"))
    result.putalpha(image.getchannel("A"))
    return result


def embed_stego_data_in_image(
    image: Image.Image, stego_data: bytes, method: str, prng_key: str | None
) -> Image.Image:
    if image.mode == "RGBA":
        return _keep_alpha(
            image,
            lambda rgb: embed_stego_data_in_image(rgb, stego_data, method, prng_key),
        )
    rgb_image = image if image.mode == "RGB" else image.convert("RGB")
    if len(stego_data) > image_capacity_bytes(rgb_image):
        raise ValueError(
            f"Payload too large: need {len(stego_data)} bytes but image can store "
            f"{image_capacity_bytes(rgb_image)} bytes"
        )
    if method not in ("lsb", "lsb-prng", "lsb-match-prng"):
        raise ValueError(f"Unknown method: {method}")
    header = None
    if len(stego_data) >= 12:
        header_len = 12 + stego_data[6] + stego_data[7]
        if len(stego_data) >= header_len:
            header = parse_header(stego_data[:header_len])
    if header is not None and header.layout == STREAMING_PRNG_VERSION:
        if method == "lsb" or not header.flags & FLAG_PRNG:
            raise ValueError("Version 3 image envelopes require a PRNG method")
        if bool(header.flags & FLAG_LSB_MATCH) != (method == "lsb-match-prng"):
            raise ValueError("Image method does not match the version 3 envelope flags")
        if not prng_key:
            raise ValueError("PRNG key required for PRNG methods")
        return embed_bytes_prng_streaming(
            rgb_image, stego_data, prng_key, lsb_match=(method == "lsb-match-prng")
        )
    if method == "lsb":
        return embed_bytes_lsb(rgb_image, stego_data)
    if method in ("lsb-prng", "lsb-match-prng"):
        if not prng_key:
            raise ValueError("PRNG key required for PRNG methods")
        bits = bytes_to_bits(stego_data)
        rng = make_rng(prng_key)
        return embed_bits_prng(
            rgb_image, bits, rng, lsb_match=(method == "lsb-match-prng")
        )
    raise ValueError(f"Unknown method: {method}")


def _bit_reader(
    image: Image.Image,
    method: str,
    prng_key: str | None,
    *,
    streaming_prng: bool = False,
    prng_count: int | None = None,
) -> Callable[[int, str], bytes]:
    """Return ``read(count, error)``, which yields the next ``count`` bytes."""
    rgb_image = image if image.mode == "RGB" else image.convert("RGB")
    channel_count = rgb_image.width * rgb_image.height * 3
    channels: np.ndarray | None = None
    positions: np.ndarray | None = None
    if method != "lsb":
        if method not in PRNG_METHODS:
            raise ValueError(f"Unknown method: {method}")
        if not prng_key:
            raise ValueError("PRNG key required for PRNG methods")
        channels = np.frombuffer(rgb_image.tobytes(), dtype=np.uint8)
        if streaming_prng:
            positions = prng_index_array(
                channel_count,
                _make_streaming_prng_rng(prng_key, "indices"),
                channel_count if prng_count is None else prng_count,
            )
        else:
            order = _permute_indices(channel_count, make_rng(prng_key))
            positions = np.frombuffer(order, dtype=order.typecode)
    limit = channel_count if positions is None else positions.size
    offset = 0

    def read(count: int, error: str) -> bytes:
        nonlocal offset
        start, stop = offset, offset + count * 8
        if stop > limit:
            raise ValueError(error)
        offset = stop
        if count == 0:
            return b""
        if positions is not None:
            values = channels[positions[start:stop].astype(np.int64)]
        else:
            # Convert only the rows holding the requested bits.
            row = rgb_image.width * 3
            first, last = start // row, (stop - 1) // row + 1
            rows = rgb_image.crop((0, first, rgb_image.width, last))
            values = np.frombuffer(rows.tobytes(), dtype=np.uint8)
            values = values[start - first * row : stop - first * row]
        return np.packbits(values & 1).tobytes()

    return read


def _read_image_header_once(
    image: Image.Image,
    method: str,
    prng_key: str | None,
    *,
    streaming_prng: bool = False,
    prng_count: int | None = None,
) -> tuple[StegoHeader, bytes, Callable[[int, str], bytes]]:
    capacity = image_capacity_bytes(image)
    read = _bit_reader(
        image,
        method,
        prng_key,
        streaming_prng=streaming_prng,
        prng_count=prng_count,
    )
    prefix = read(12, "Header too short; not a valid stego payload")
    header_bytes = prefix + read(
        prefix[6] + prefix[7], "Header incomplete; missing salt or nonce bytes"
    )
    header = parse_header(header_bytes)
    if len(header_bytes) + header.payload_len > capacity:
        raise ValueError("Image does not contain the full payload")
    return header, header_bytes, read


def _read_image_header(
    image: Image.Image, method: str, prng_key: str | None
) -> tuple[StegoHeader, bytes, Callable[[int, str], bytes]]:
    if method not in {"lsb", "lsb-prng", "lsb-match-prng"}:
        raise ValueError(f"Unknown method: {method}")
    is_prng = method != "lsb"
    if is_prng and not prng_key:
        raise ValueError("PRNG key required for PRNG methods")
    if not is_prng:
        result = _read_image_header_once(image, method, prng_key)
        if result[0].layout == STREAMING_PRNG_VERSION:
            raise ValueError("Version 3 image envelope requires a PRNG method")
        return result

    try:
        streaming_result = _read_image_header_once(
            image,
            method,
            prng_key,
            streaming_prng=True,
            prng_count=min(
                image.width * image.height * 3,
                (12 + 255 + 255) * 8,
            ),
        )
    except ValueError:
        streaming_result = None
    if streaming_result is not None:
        streaming_header = streaming_result[0]
        if streaming_header.layout == STREAMING_PRNG_VERSION:
            if not streaming_header.flags & FLAG_PRNG:
                raise ValueError("Unsupported version 3 PRNG image envelope")
            expected_lsb_match = method == "lsb-match-prng"
            if bool(streaming_header.flags & FLAG_LSB_MATCH) != expected_lsb_match:
                raise ValueError(
                    "Image method does not match the version 3 envelope flags"
                )
            expected_header = streaming_result[1]
            streaming_result = None
            full_result = _read_image_header_once(
                image,
                method,
                prng_key,
                streaming_prng=True,
                prng_count=(len(expected_header) + streaming_header.payload_len) * 8,
            )
            if full_result[1] != expected_header:
                raise ValueError("Version 3 image header changed during extraction")
            return full_result

    channel_count = image.width * image.height * 3
    if channel_count > MAX_LEGACY_PRNG_CHANNELS:
        raise ValueError(
            f"{_NO_PRNG_PAYLOAD}. Legacy version 1 and 2 PRNG images are limited to "
            f"{MAX_LEGACY_PRNG_CHANNELS:,} channel positions, so a larger one cannot "
            "be read."
        )

    try:
        legacy_result = _read_image_header_once(image, method, prng_key)
    except ValueError as exc:
        raise ValueError(f"{_NO_PRNG_PAYLOAD} ({exc})") from exc
    if legacy_result[0].layout == STREAMING_PRNG_VERSION:
        raise ValueError("Unsupported version 3 PRNG image envelope")
    return legacy_result


def extract_image_header(
    image: Image.Image, method: str, prng_key: str | None
) -> StegoHeader:
    """Read and validate the image envelope header without loading its payload."""
    header, _header_bytes, _read = _read_image_header(image, method, prng_key)
    return header


def extract_stego_data_from_image(
    image: Image.Image, method: str, prng_key: str | None
) -> bytes:
    header, header_bytes, read = _read_image_header(image, method, prng_key)
    payload = read(header.payload_len, "Image does not contain the full payload")
    return header_bytes + payload


def max_image_payload_bytes(
    image: Image.Image,
    *,
    password: str | None,
    compress: bool,
    comment: str | None,
    expires: str | None,
    filename: str | None = None,
    method: str = "lsb",
) -> int:
    """Return the input limit that an image envelope can accept before embedding."""
    metadata = build_metadata(comment, expires, filename)

    if compress:
        return max_input_payload_bytes(compress=True, metadata=metadata)

    if method == SECURE_METHOD:
        metadata_size = estimate_stego_payload_size(
            b"", encrypted=False, compress=False, metadata=metadata
        ) - estimate_stego_payload_size(
            b"", encrypted=False, compress=False, metadata=None
        )
        return secure.capacity_bytes(image) - metadata_size

    empty_envelope_size = estimate_stego_payload_size(
        b"",
        encrypted=bool(password),
        compress=False,
        metadata=metadata,
    )
    return image_capacity_bytes(image) - empty_envelope_size


def default_encode_method(password: str | None) -> str:
    """Scatter by default whenever there is a password to derive positions from."""
    return SECURE_METHOD if password else "lsb"


def encode_into_image(
    image: Image.Image,
    payload: bytes,
    *,
    method: str,
    password: str | None = None,
    prng_key: str | None = None,
    compress: bool = False,
    comment: str | None = None,
    expires: str | None = None,
    filename: str | None = None,
    flags: int = 0,
) -> Image.Image:
    """Build the right envelope for ``method`` and embed it in a copy of ``image``."""
    if method not in IMAGE_METHODS:
        raise ValueError(f"Unknown method: {method}")
    if method == SECURE_METHOD:
        metadata = build_metadata(comment, expires, filename)
        if filename and compress and (
            4 + len(json.dumps(metadata).encode("utf-8")) + len(payload)
            > MAX_DECOMPRESSED_PAYLOAD_BYTES
        ):
            # Same rule as build_stego_payload: the name never lowers the bound.
            metadata = build_metadata(comment, expires)
        elif filename and (
            estimate_stego_payload_size(
                payload, encrypted=False, compress=compress, metadata=metadata
            )
            - estimate_stego_payload_size(
                b"", encrypted=False, compress=False, metadata=None
            )
            > secure.capacity_bytes(image)
        ):
            metadata = build_metadata(comment, expires)
        return _keep_alpha(
            image,
            lambda rgb: secure.embed(
                rgb,
                payload,
                password,
                compress=compress,
                metadata=metadata,
                expires=expires,
            ),
        )
    version = VERSION
    if method in PRNG_METHODS:
        flags |= FLAG_PRNG
        if method == "lsb-match-prng":
            flags |= FLAG_LSB_MATCH
        version = STREAMING_PRNG_VERSION
    stego_data = build_stego_payload(
        payload,
        flags,
        password,
        compress,
        comment,
        expires,
        version=version,
        filename=filename,
        size_limit=image_capacity_bytes(image),
    )[0]
    return embed_stego_data_in_image(image, stego_data, method, prng_key)


def decode_from_image(
    image: Image.Image,
    *,
    method: str | None = None,
    password: str | None = None,
    prng_key: str | None = None,
) -> tuple[bytes, dict | None]:
    """Decode a payload. Without ``method``, try sequential then secure."""
    if method is None:
        try:
            header = extract_image_header(image, "lsb", None)
        except ValueError as exc:
            if password:
                return secure.extract(image, password)
            raise ValueError(
                f"No payload found. If a password or PRNG key was used, supply it "
                f"({exc})"
            ) from exc
        del header
        method = "lsb"
    if method == SECURE_METHOD:
        return secure.extract(image, password)
    stego_data = extract_stego_data_from_image(image, method, prng_key)
    _flags, plaintext, metadata = parse_stego_payload(stego_data, password)
    return plaintext, metadata


def read_payload(
    message: str | None,
    in_file: str | None,
    *,
    max_bytes: int | None = None,
) -> bytes:
    """Read payload data from message string or input file."""
    if message is not None and in_file is not None:
        raise ValueError("Cannot specify both --message and --in-file")
    if message is None and in_file is None:
        raise ValueError("Must specify either --message or --in-file")
    if message is not None:
        payload = message.encode("utf-8")
        if max_bytes is not None and len(payload) > max_bytes:
            if max_bytes < 0:
                raise ValueError("Payload too large: exceeds the available capacity")
            raise ValueError(
                f"Payload too large: exceeds the {max_bytes:,}-byte input limit"
            )
        return payload
    assert in_file is not None
    if max_bytes is not None:
        return read_bounded_file(in_file, max_bytes)
    with open(in_file, "rb") as f:
        return f.read()


def _remux_video_frame_audio(
    source_path: str, encoded_video_path: Path, remuxed_output_path: Path
) -> None:
    """Remux the encoded frames with all source audio streams, if any."""
    command = [
        imageio_ffmpeg.get_ffmpeg_exe(),
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-copyts",
        "-start_at_zero",
        "-i",
        str(encoded_video_path),
        "-i",
        source_path,
        "-map",
        "0:v:0",
        "-map",
        "1:a?",
        "-c",
        "copy",
        "-map_metadata",
        "1",
        "-avoid_negative_ts",
        "make_zero",
        str(remuxed_output_path),
    ]
    try:
        result = subprocess.run(command, capture_output=True, text=True)
    except OSError as exc:
        raise ValueError("Could not run FFmpeg to preserve source audio") from exc
    if result.returncode != 0:
        details = result.stderr.strip()
        message = "FFmpeg could not remux source audio into the lossless MKV output"
        if details:
            message = f"{message}: {details[-1000:]}"
        raise ValueError(message)
    if not remuxed_output_path.is_file() or remuxed_output_path.stat().st_size == 0:
        raise ValueError("FFmpeg produced no lossless MKV output")


def embed_data_in_video_frame(
    video_path: str,
    output_path: str,
    frame_index: int,
    message: str | None = None,
    in_file: str | None = None,
    password: str | None = None,
    method: str | None = None,
    prng_key: str | None = None,
    compress: bool = False,
    comment: str | None = None,
    expires: str | None = None,
    store_filename: bool = True,
) -> None:
    _require_output_suffix(output_path, ".mkv", "Video-frame")
    ensure_output_differs_from_input(video_path, output_path, "Video-frame")
    ensure_output_differs_from_payloads(output_path, in_file)
    if frame_index < 0:
        raise ValueError("Frame index out of range")

    probe = imageio.get_reader(video_path)
    try:
        meta = probe.get_meta_data()
        try:
            selected_frame = probe.get_data(frame_index)
        except IndexError as exc:
            raise ValueError("Frame index out of range") from exc
        selected_image = Image.fromarray(selected_frame).convert("RGB")
        method = method or default_encode_method(password)
        filename = Path(in_file).name if in_file and store_filename else None
        payload_limit = max_image_payload_bytes(
            selected_image,
            password=password,
            compress=compress,
            comment=comment,
            expires=expires,
            method=method,
        )
        payload = read_payload(message, in_file, max_bytes=payload_limit)

        def embed(frame_image: Image.Image) -> np.ndarray:
            return np.asarray(
                encode_into_image(
                    frame_image,
                    payload,
                    method=method,
                    password=password,
                    prng_key=prng_key,
                    compress=compress,
                    comment=comment,
                    expires=expires,
                    filename=filename,
                    flags=FLAG_PAYLOAD_TEXT,
                )
            )

        # Try once so capacity and key errors surface before rewriting the video.
        embed(selected_image)
        fps = meta.get("fps") or 24
    finally:
        probe.close()

    temporary_outputs: list[Path] = []
    try:
        output = Path(output_path)
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{output.stem}.frames.", suffix=".mkv", dir=output.parent
        )
        temporary_output = Path(temporary_name)
        temporary_outputs.append(temporary_output)
        os.close(fd)

        fd, remuxed_name = tempfile.mkstemp(
            prefix=f".{output.stem}.remux.", suffix=".mkv", dir=output.parent
        )
        remuxed_output = Path(remuxed_name)
        temporary_outputs.append(remuxed_output)
        os.close(fd)

        reader = imageio.get_reader(video_path)
        try:
            writer = imageio.get_writer(
                str(temporary_output),
                fps=fps,
                codec="ffv1",
                pixelformat="bgr0",
                macro_block_size=1,
                format="FFMPEG",
            )
            try:
                for idx, frame in enumerate(reader):
                    if idx == frame_index:
                        # Embed in the frame being rewritten, not the probed one:
                        # seeking and sequential reads can disagree.
                        frame = embed(Image.fromarray(frame).convert("RGB"))
                    else:
                        frame = np.asarray(Image.fromarray(frame).convert("RGB"))
                    writer.append_data(frame)
            finally:
                writer.close()
        finally:
            reader.close()

        _remux_video_frame_audio(video_path, temporary_output, remuxed_output)
        temporary_output.unlink()
        os.replace(remuxed_output, output)
    except BaseException:
        for temporary_output in temporary_outputs:
            try:
                temporary_output.unlink()
            except FileNotFoundError:
                pass
        raise


def extract_data_from_video_frame(
    video_path: str,
    frame_index: int,
    password: str | None = None,
    method: str | None = None,
    prng_key: str | None = None,
    metadata_sink: dict | None = None,
) -> bytes:
    if frame_index < 0:
        raise ValueError("Frame index out of range")
    reader = imageio.get_reader(video_path)
    try:
        frame = reader.get_data(frame_index)
    except IndexError as exc:
        raise ValueError("Frame index out of range") from exc
    finally:
        reader.close()
    pil = Image.fromarray(frame).convert("RGB")
    plaintext, metadata = decode_from_image(
        pil, method=method, password=password, prng_key=prng_key
    )
    if metadata_sink is not None and metadata:
        metadata_sink.update(metadata)
    return plaintext
