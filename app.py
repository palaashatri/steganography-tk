"""Command-line LSB steganography with optional AES-GCM protection.

CLI wrapper around the stego package.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Sequence, TextIO

from mutagen import MutagenError
from pypdf.errors import PyPdfError

# Import all steganography operations from stego package
from stego import (
    # Core operations
    load_image,
    read_payload,
    # Image operations
    embed_data_in_video_frame,
    extract_data_from_video_frame,
    # Audio operations
    embed_data_in_audio,
    extract_data_from_audio,
    # Video operations
    embed_data_in_video,
    extract_data_from_video,
    # PDF operations
    embed_data_in_pdf,
    extract_data_from_pdf,
    # Utilities
    generate_qr_code,
    create_portable_decoder,
    create_windows_file_association,
    ensure_output_differs_from_input,
    ensure_output_differs_from_payloads,
    paths_refer_to_same_file,
)
from stego.core import safe_filename
from stego.image import (
    IMAGE_METHODS,
    decode_from_image,
    default_encode_method,
    encode_into_image,
    load_cover_image,
    max_image_payload_bytes,
)


def add_credentials_stdin_option(parser: argparse.ArgumentParser) -> None:
    """Add the stdin credential transport used by the GUI and CLI."""
    parser.add_argument(
        "--credentials-stdin",
        action="store_true",
        help="Read password and PRNG key from a JSON object on stdin",
    )


def apply_stdin_credentials(
    args: argparse.Namespace, stream: TextIO | None = None
) -> None:
    """Read GUI credentials from one JSON object on stdin when requested."""
    if not getattr(args, "credentials_stdin", False):
        return

    credentials = json.load(stream or sys.stdin)
    if not isinstance(credentials, dict):
        raise ValueError("Credentials on stdin must be a JSON object")
    unknown = credentials.keys() - {"password", "prng_key"}
    if unknown:
        raise ValueError("Credentials on stdin contain unsupported fields")

    for name, value in credentials.items():
        if not isinstance(value, str):
            raise ValueError(f"Credential {name!r} must be a string")
        if not hasattr(args, name):
            raise ValueError(f"This command does not accept {name!r} credentials")
        if getattr(args, name) is not None:
            raise ValueError(f"Do not pass {name!r} both as an option and on stdin")
        setattr(args, name, value)


def encode_image(args: argparse.Namespace) -> None:
    """Encode data into image using LSB steganography."""
    if Path(args.out).suffix.lower() != ".png":
        raise ValueError("Image stego output must use the PNG format")
    ensure_output_differs_from_input(args.image, args.out, "Image")
    ensure_output_differs_from_payloads(args.out, args.in_file)
    image = load_cover_image(args.image)
    method = args.method or default_encode_method(args.password)
    filename = (
        Path(args.in_file).name
        if args.in_file and not getattr(args, "no_filename", False)
        else None
    )
    payload_limit = max_image_payload_bytes(
        image,
        password=args.password,
        compress=args.compress,
        comment=args.comment,
        expires=args.expires,
        method=method,
    )
    payload = read_payload(args.message, args.in_file, max_bytes=payload_limit)
    stego_image = encode_into_image(
        image,
        payload,
        method=method,
        password=args.password,
        prng_key=args.prng_key,
        compress=args.compress,
        comment=args.comment,
        expires=args.expires,
        filename=filename,
    )
    # Write beside the target and rename, so an interrupted run leaves no half file.
    staged = Path(args.out).with_name(f".{Path(args.out).name}.{os.urandom(6).hex()}")
    try:
        stego_image.save(staged, format="PNG")
        os.replace(staged, args.out)
    finally:
        staged.unlink(missing_ok=True)
    logging.info("Wrote stego image to %s (method %s)", args.out, method)


def _check_metadata_out(args: argparse.Namespace, carrier: str) -> None:
    """Refuse a metadata file that would replace the carrier or the payload output."""
    destination = getattr(args, "metadata_out", None)
    if not destination:
        return
    if paths_refer_to_same_file(carrier, destination):
        raise ValueError("Metadata output must differ from the carrier file")
    out = getattr(args, "out", None)
    if out and paths_refer_to_same_file(out, destination):
        raise ValueError("Metadata output must differ from the decoded output")


def _write_metadata(args: argparse.Namespace, metadata: dict | None) -> None:
    """Write the stored comment and file name for callers that ask for them."""
    destination = getattr(args, "metadata_out", None)
    if not destination:
        return
    details = {
        "filename": safe_filename((metadata or {}).get("filename")),
        "comment": (metadata or {}).get("comment") or "",
    }
    Path(destination).write_text(json.dumps(details), encoding="utf-8")


def decode_image(args: argparse.Namespace) -> None:
    """Decode data from image using LSB steganography."""
    if args.out:
        ensure_output_differs_from_input(args.image, args.out, "Image")
    _check_metadata_out(args, args.image)
    image = load_image(args.image)
    plaintext, metadata = decode_from_image(
        image, method=args.method, password=args.password, prng_key=args.prng_key
    )
    _write_metadata(args, metadata)

    if args.out:
        with open(args.out, "wb") as f:
            f.write(plaintext)
        logging.info("Wrote decoded payload to %s", args.out)
    else:
        name = safe_filename((metadata or {}).get("filename"))
        if name:
            logging.info("Stored file name: %s", name)
        try:
            print(plaintext.decode("utf-8"))
        except UnicodeDecodeError:
            print(plaintext.decode("utf-8", errors="replace"))


def encode_audio(args: argparse.Namespace) -> None:
    """Encode data into audio file."""
    embed_data_in_audio(
        args.audio,
        args.out,
        password=args.password,
        message=getattr(args, "message", None),
        in_file=getattr(args, "in_file", None),
        image_path=getattr(args, "image", None),
        compress=getattr(args, "compress", False),
        comment=getattr(args, "comment", None),
        expires=getattr(args, "expires", None),
        store_filename=not getattr(args, "no_filename", False),
    )


def decode_audio(args: argparse.Namespace) -> None:
    """Decode data from audio file."""
    _check_metadata_out(args, args.audio)
    metadata: dict = {}
    extract_data_from_audio(
        args.audio, args.out, password=args.password, metadata_sink=metadata
    )
    _write_metadata(args, metadata)


def encode_video(args: argparse.Namespace) -> None:
    """Encode data into video file."""
    embed_data_in_video(
        args.video,
        args.out,
        password=args.password,
        message=getattr(args, "message", None),
        in_file=getattr(args, "in_file", None),
        image_path=getattr(args, "image", None),
        mp3_path=getattr(args, "mp3", None),
        compress=getattr(args, "compress", False),
        comment=getattr(args, "comment", None),
        expires=getattr(args, "expires", None),
        store_filename=not getattr(args, "no_filename", False),
    )


def decode_video(args: argparse.Namespace) -> None:
    """Decode data from video file."""
    _check_metadata_out(args, args.video)
    metadata: dict = {}
    extract_data_from_video(
        args.video, args.out, password=args.password, metadata_sink=metadata
    )
    _write_metadata(args, metadata)


def encode_pdf(args: argparse.Namespace) -> None:
    """Encode data into PDF file."""
    embed_data_in_pdf(
        args.pdf,
        args.out,
        password=args.password,
        message=getattr(args, "message", None),
        in_file=getattr(args, "in_file", None),
        compress=getattr(args, "compress", False),
        comment=getattr(args, "comment", None),
        expires=getattr(args, "expires", None),
        store_filename=not getattr(args, "no_filename", False),
    )


def decode_pdf(args: argparse.Namespace) -> None:
    """Decode data from PDF file."""
    _check_metadata_out(args, args.pdf)
    metadata: dict = {}
    extract_data_from_pdf(
        args.pdf, args.out, password=args.password, metadata_sink=metadata
    )
    _write_metadata(args, metadata)


def encode_video_frame(args: argparse.Namespace) -> None:
    """Encode data into video frame."""
    if Path(args.out).suffix.lower() != ".mkv":
        raise ValueError("Video-frame stego output must use the MKV format")
    embed_data_in_video_frame(
        args.video,
        args.out,
        args.frame,
        message=getattr(args, "message", None),
        in_file=getattr(args, "in_file", None),
        password=args.password,
        method=getattr(args, "method", None),
        prng_key=getattr(args, "prng_key", None),
        compress=getattr(args, "compress", False),
        comment=getattr(args, "comment", None),
        expires=getattr(args, "expires", None),
        store_filename=not getattr(args, "no_filename", False),
    )


def decode_video_frame(args: argparse.Namespace) -> None:
    """Decode data from video frame."""
    ensure_output_differs_from_input(args.video, args.out, "Video")
    _check_metadata_out(args, args.video)
    metadata: dict = {}
    plaintext = extract_data_from_video_frame(
        args.video,
        args.frame,
        password=args.password,
        method=getattr(args, "method", None),
        prng_key=getattr(args, "prng_key", None),
        metadata_sink=metadata,
    )
    _write_metadata(args, metadata)
    with open(args.out, "wb") as f:
        f.write(plaintext)
    logging.info("Wrote decoded payload to %s", args.out)


def generate_qr(args: argparse.Namespace) -> None:
    """Generate QR code."""
    generate_qr_code(args.text, args.out)
    logging.info("Generated QR code: %s", args.out)


def build_portable_decoder(args: argparse.Namespace) -> None:
    """Create portable decoder package."""
    create_portable_decoder(
        args.stego,
        args.out,
        getattr(args, "method", None),
        getattr(args, "prng_key", None),
        getattr(args, "password", None),
        getattr(args, "frame", None),
    )
    logging.info("Created portable decoder: %s", args.out)


def generate_file_association(args: argparse.Namespace) -> None:
    """Generate Windows file association registry file."""
    create_windows_file_association(args.out, args.app_path, args.python_path)
    logging.info("Generated file association registry: %s", args.out)


ENCODE_METHOD_HELP = (
    "Default: lsb-secure with a password (no readable header), otherwise lsb"
)
DECODE_METHOD_HELP = (
    "Default: detect lsb or lsb-secure; PRNG methods must be named"
)


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for CLI."""
    parser = argparse.ArgumentParser(
        prog="stego",
        description=(
            "Image LSB steganography with optional AES-GCM; audio, video, and PDF "
            "commands store visible metadata and do not hide it"
        ),
    )
    parser.add_argument(
        "--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"]
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # Image encode
    enc_img = subparsers.add_parser("encode", help="Encode data into image")
    enc_img.add_argument("--image", required=True, help="Input image path")
    enc_img.add_argument("--out", required=True, help="Output stego image path")
    enc_img.add_argument("--message", help="Text message to hide")
    enc_img.add_argument("--in-file", help="File to hide")
    enc_img.add_argument("--password", help="Encryption password")
    enc_img.add_argument("--method", choices=IMAGE_METHODS, help=ENCODE_METHOD_HELP)
    enc_img.add_argument("--prng-key", help="PRNG key for lsb-prng methods")
    add_credentials_stdin_option(enc_img)
    enc_img.add_argument("--compress", action="store_true", help="Compress payload")
    enc_img.add_argument("--comment", help="Metadata comment")
    enc_img.add_argument("--expires", help="Expiration date (ISO format)")
    enc_img.add_argument(
        "--no-filename",
        action="store_true",
        help="Do not store the payload file's name in the envelope",
    )
    enc_img.set_defaults(func=encode_image)

    # Image decode
    dec_img = subparsers.add_parser("decode", help="Decode data from image")
    dec_img.add_argument("--image", required=True, help="Stego image path")
    dec_img.add_argument("--out", help="Output file path (prints to stdout if omitted)")
    dec_img.add_argument("--password", help="Decryption password")
    dec_img.add_argument("--method", choices=IMAGE_METHODS, help=DECODE_METHOD_HELP)
    dec_img.add_argument("--prng-key", help="PRNG key")
    add_credentials_stdin_option(dec_img)
    dec_img.add_argument("--metadata-out", help=argparse.SUPPRESS)
    dec_img.set_defaults(func=decode_image)

    # Audio encode
    enc_aud = subparsers.add_parser(
        "audio-encode",
        help="Store data in visible audio metadata (not steganography; 1,000,000-byte encoded limit)",
        description=(
            "Store a payload in visible metadata tags, not steganography. Anyone inspecting "
            "metadata can see that a payload is stored; contents are readable unless "
            "AES-GCM encryption was enabled with a password. Encoded envelope limit: "
            "1,000,000 bytes."
        ),
    )
    enc_aud.add_argument("--audio", required=True, help="Input audio path")
    enc_aud.add_argument("--out", required=True, help="Output audio carrier path")
    enc_aud.add_argument("--message", help="Text message")
    enc_aud.add_argument("--in-file", help="File to hide")
    enc_aud.add_argument(
        "--image", help="Original image file bytes for MP3 or MP4-family metadata"
    )
    enc_aud.add_argument("--password", help="Encryption password")
    add_credentials_stdin_option(enc_aud)
    enc_aud.add_argument("--compress", action="store_true")
    enc_aud.add_argument("--comment", help="Metadata comment")
    enc_aud.add_argument("--expires", help="Expiration date")
    enc_aud.add_argument(
        "--no-filename",
        action="store_true",
        help="Do not store the payload file's name in the envelope",
    )
    enc_aud.set_defaults(func=encode_audio)

    # Audio decode
    dec_aud = subparsers.add_parser(
        "audio-decode", help="Extract a payload from visible audio metadata"
    )
    dec_aud.add_argument("--audio", required=True, help="Audio carrier path")
    dec_aud.add_argument("--out", required=True, help="Output path")
    dec_aud.add_argument("--password", help="Decryption password")
    add_credentials_stdin_option(dec_aud)
    dec_aud.add_argument("--metadata-out", help=argparse.SUPPRESS)
    dec_aud.set_defaults(func=decode_audio)

    # Video encode
    enc_vid = subparsers.add_parser(
        "video-encode",
        help="Store data in visible video metadata (not steganography; 1,000,000-byte encoded limit)",
        description=(
            "Store a payload in visible metadata tags/comments, not steganography. Anyone "
            "inspecting metadata can see that a payload is stored; contents are readable "
            "unless AES-GCM encryption was enabled with a password. Encoded envelope "
            "limit: 1,000,000 bytes."
        ),
    )
    enc_vid.add_argument("--video", required=True, help="Input video path")
    enc_vid.add_argument("--out", required=True, help="Output video carrier path")
    enc_vid.add_argument("--message", help="Text message")
    enc_vid.add_argument("--in-file", help="File to hide")
    enc_vid.add_argument(
        "--image", help="Original image file bytes for MP4-family metadata"
    )
    enc_vid.add_argument(
        "--mp3", help="Original MP3 file bytes for MP4-family metadata"
    )
    enc_vid.add_argument("--password", help="Encryption password")
    add_credentials_stdin_option(enc_vid)
    enc_vid.add_argument("--compress", action="store_true")
    enc_vid.add_argument("--comment", help="Metadata comment")
    enc_vid.add_argument("--expires", help="Expiration date")
    enc_vid.add_argument(
        "--no-filename",
        action="store_true",
        help="Do not store the payload file's name in the envelope",
    )
    enc_vid.set_defaults(func=encode_video)

    # Video decode
    dec_vid = subparsers.add_parser(
        "video-decode", help="Extract a payload from visible video metadata"
    )
    dec_vid.add_argument("--video", required=True, help="Video carrier path")
    dec_vid.add_argument("--out", required=True, help="Output path")
    dec_vid.add_argument("--password", help="Decryption password")
    add_credentials_stdin_option(dec_vid)
    dec_vid.add_argument("--metadata-out", help=argparse.SUPPRESS)
    dec_vid.set_defaults(func=decode_video)

    # PDF encode
    enc_pdf = subparsers.add_parser(
        "pdf-encode",
        help="Store data in visible PDF metadata (not steganography; 1,000,000-byte encoded limit)",
        description=(
            "Store a payload in visible metadata in PDF document properties, not steganography. Anyone "
            "inspecting metadata can see that a payload is stored; contents are readable "
            "unless AES-GCM encryption was enabled with a password. Encoded envelope "
            "limit: 1,000,000 bytes."
        ),
    )
    enc_pdf.add_argument("--pdf", required=True, help="Input PDF path")
    enc_pdf.add_argument("--out", required=True, help="Output PDF carrier path")
    enc_pdf.add_argument("--message", help="Text message")
    enc_pdf.add_argument("--in-file", help="File to hide")
    enc_pdf.add_argument("--password", help="Encryption password")
    add_credentials_stdin_option(enc_pdf)
    enc_pdf.add_argument("--compress", action="store_true")
    enc_pdf.add_argument("--comment", help="Metadata comment")
    enc_pdf.add_argument("--expires", help="Expiration date")
    enc_pdf.add_argument(
        "--no-filename",
        action="store_true",
        help="Do not store the payload file's name in the envelope",
    )
    enc_pdf.set_defaults(func=encode_pdf)

    # PDF decode
    dec_pdf = subparsers.add_parser(
        "pdf-decode", help="Extract a payload from visible PDF metadata"
    )
    dec_pdf.add_argument("--pdf", required=True, help="PDF carrier path")
    dec_pdf.add_argument("--out", required=True, help="Output path")
    dec_pdf.add_argument("--password", help="Decryption password")
    add_credentials_stdin_option(dec_pdf)
    dec_pdf.add_argument("--metadata-out", help=argparse.SUPPRESS)
    dec_pdf.set_defaults(func=decode_pdf)

    # Video frame encode
    enc_vf = subparsers.add_parser(
        "video-frame-encode", help="Encode data into video frame"
    )
    enc_vf.add_argument("--video", required=True, help="Input video path")
    enc_vf.add_argument("--out", required=True, help="Output stego video path")
    enc_vf.add_argument("--frame", type=int, required=True, help="Frame index")
    enc_vf.add_argument("--message", help="Text message")
    enc_vf.add_argument("--in-file", help="File to hide")
    enc_vf.add_argument("--password", help="Encryption password")
    enc_vf.add_argument("--method", choices=IMAGE_METHODS, help=ENCODE_METHOD_HELP)
    enc_vf.add_argument("--prng-key", help="PRNG key")
    add_credentials_stdin_option(enc_vf)
    enc_vf.add_argument("--compress", action="store_true")
    enc_vf.add_argument("--comment", help="Metadata comment")
    enc_vf.add_argument("--expires", help="Expiration date")
    enc_vf.add_argument(
        "--no-filename",
        action="store_true",
        help="Do not store the payload file's name in the envelope",
    )
    enc_vf.set_defaults(func=encode_video_frame)

    # Video frame decode
    dec_vf = subparsers.add_parser(
        "video-frame-decode", help="Decode data from video frame"
    )
    dec_vf.add_argument("--video", required=True, help="Stego video path")
    dec_vf.add_argument("--frame", type=int, required=True, help="Frame index")
    dec_vf.add_argument("--out", required=True, help="Output path")
    dec_vf.add_argument("--password", help="Decryption password")
    dec_vf.add_argument("--method", choices=IMAGE_METHODS, help=DECODE_METHOD_HELP)
    dec_vf.add_argument("--prng-key", help="PRNG key")
    add_credentials_stdin_option(dec_vf)
    dec_vf.add_argument("--metadata-out", help=argparse.SUPPRESS)
    dec_vf.set_defaults(func=decode_video_frame)

    # QR code
    qr = subparsers.add_parser("qr", help="Generate QR code")
    qr.add_argument("--text", required=True, help="Text to encode")
    qr.add_argument("--out", required=True, help="Output image path")
    qr.set_defaults(func=generate_qr)

    # Portable decoder
    decoder = subparsers.add_parser("portable-decoder", help="Create portable decoder")
    decoder.add_argument("--stego", required=True, help="Stego file path")
    decoder.add_argument("--out", required=True, help="Output zip path")
    decoder.add_argument("--method", choices=IMAGE_METHODS)
    decoder.add_argument("--prng-key")
    decoder.add_argument("--password")
    add_credentials_stdin_option(decoder)
    decoder.add_argument("--frame", type=int, help="Video frame index")
    decoder.set_defaults(func=build_portable_decoder)

    # File association
    assoc = subparsers.add_parser(
        "file-assoc", help="Generate Windows file association"
    )
    assoc.add_argument("--out", required=True, help="Output .reg file path")
    assoc.add_argument("--app-path", required=True, help="Path to app.py")
    assoc.add_argument("--python-path", required=True, help="Path to python executable")
    assoc.set_defaults(func=generate_file_association)

    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Main entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        apply_stdin_credentials(args)
    except (ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper()),
        format="%(levelname)s: %(message)s",
    )

    try:
        args.func(args)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    except (MutagenError, PyPdfError) as exc:
        parser.error(f"The file is damaged or not the expected type: {exc}")


if __name__ == "__main__":
    main()
