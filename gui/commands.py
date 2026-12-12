"""Command lines the GUI runs, including packaging helpers."""

from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any, Callable, Sequence

from gui.constants import (
    VIDEO_FRAME_FILE_EXTENSIONS,
)
from stego import (
    AUDIO_EXTS,
    MP4_CONTAINER_EXTS,
    VIDEO_EXTS,
    paths_refer_to_same_file,
)


def build_secret_command(
    command: Sequence[str],
    *,
    password: str | None = None,
    prng_key: str | None = None,
) -> tuple[list[str], str | None]:
    """Keep GUI credentials out of argv by sending JSON through subprocess stdin."""
    credentials = {}
    if password is not None:
        credentials["password"] = password
    if prng_key is not None:
        credentials["prng_key"] = prng_key
    if not credentials:
        return list(command), None
    if "--credentials-stdin" in command:
        raise ValueError("Credential transport flag is already present")
    return [*command, "--credentials-stdin"], json.dumps(
        credentials, ensure_ascii=True, separators=(",", ":")
    )


def build_image_decode_command(
    stego_path: str, output_path: str, method: str
) -> list[str]:
    """Build an image extraction command that always writes a binary-safe file."""
    if not stego_path:
        raise ValueError("Select a stego image.")
    if not output_path.strip():
        raise ValueError("Select an output file path for extracted data.")
    command = build_cli_command("decode", "--image", stego_path, "--out", output_path)
    if method != "auto":
        command.extend(["--method", method])
    return command


def payload_source_arguments(message: str, payload_file: str) -> list[str]:
    """Return exactly one message or file argument pair for an embed operation."""
    has_message = bool(message)
    has_file = bool(payload_file)
    if has_message and has_file:
        raise ValueError("Choose either a message or a payload file, not both.")
    if not has_message and not has_file:
        raise ValueError("Enter a message or select a payload file.")
    return ["--in-file", payload_file] if has_file else ["--message", message]


def packaged_cli_path(
    executable_path: str | Path | None = None,
    platform: str | None = None,
) -> Path:
    """Resolve the standalone CLI beside a frozen GUI executable or app bundle."""
    executable = Path(executable_path or sys.executable).resolve()
    runtime_platform = platform or sys.platform
    cli_name = "stego-cli.exe" if runtime_platform == "win32" else "stego-cli"
    app_bundle = next(
        (parent for parent in executable.parents if parent.suffix.lower() == ".app"),
        None,
    )
    if app_bundle is not None:
        return app_bundle.parent / cli_name
    return executable.with_name(cli_name)


def build_cli_command(*arguments: str) -> list[str]:
    """Build a shell-free source or frozen CLI command."""
    if getattr(sys, "frozen", False):
        return [str(packaged_cli_path()), *arguments]
    app_path = Path(__file__).resolve().parent.parent / "app.py"
    return [sys.executable, str(app_path), *arguments]


def build_qr_command(text: str, output_path: str) -> list[str]:
    return build_cli_command("qr", "--text", text, "--out", output_path)


def build_portable_decoder_command(
    stego_path: str,
    output_path: str,
    *,
    method: str | None = None,
    prng_key: str | None = None,
    password: str | None = None,
    frame: int | str | None = None,
) -> list[str]:
    """Build an archive command; the runtime launcher collects credentials."""
    if getattr(sys, "frozen", False):
        raise RuntimeError(
            "Frozen builds must package the sibling CLI with build_portable_decoder_action"
        )
    command = build_cli_command(
        "portable-decoder", "--stego", stego_path, "--out", output_path
    )
    if method:
        command.extend(["--method", method])
    if frame not in (None, ""):
        command.extend(["--frame", str(frame)])
    return command


def build_file_association_command(output_path: str) -> list[str]:
    if getattr(sys, "frozen", False):
        raise RuntimeError(
            "Frozen builds must create registry content for the packaged CLI"
        )
    app_path = Path(__file__).resolve().parent.parent / "app.py"
    return build_cli_command(
        "file-assoc",
        "--out",
        output_path,
        "--app-path",
        str(app_path),
        "--python-path",
        sys.executable,
    )


def build_metadata_encode_command(
    media_type: str,
    input_path: str,
    output_path: str,
    *,
    message: str | None = None,
    payload_file: str | None = None,
    password: str | None = None,
    compress: bool = False,
    comment: str | None = None,
    expires: str | None = None,
) -> list[str]:
    """Build a metadata encoder command; pass password separately to subprocess stdin."""
    if media_type not in {"audio", "video", "pdf"}:
        raise ValueError(f"Unsupported metadata carrier: {media_type}")
    source_flag = "--pdf" if media_type == "pdf" else f"--{media_type}"
    command = build_cli_command(
        f"{media_type}-encode", source_flag, input_path, "--out", output_path
    )
    command.extend(payload_source_arguments(message or "", payload_file or ""))
    if compress:
        command.append("--compress")
    if comment:
        command.extend(["--comment", comment])
    if expires:
        command.extend(["--expires", expires])
    return command


def build_metadata_decode_command(
    media_type: str,
    input_path: str,
    output_path: str,
    *,
    password: str | None = None,
) -> list[str]:
    """Build a metadata decoder command; pass password separately to subprocess stdin."""
    if media_type not in {"audio", "video", "pdf"}:
        raise ValueError(f"Unsupported metadata carrier: {media_type}")
    source_flag = "--pdf" if media_type == "pdf" else f"--{media_type}"
    command = build_cli_command(
        f"{media_type}-decode", source_flag, input_path, "--out", output_path
    )
    return command


def build_frozen_portable_decoder(
    stego_path: str | Path,
    output_zip: str | Path,
    *,
    cli_path: str | Path,
    method: str | None = None,
    prng_key: str | None = None,
    password: str | None = None,
    frame: int | None = None,
) -> None:
    """Package a frozen CLI beside a carrier and a small decoder launcher."""
    carrier_path = Path(stego_path).resolve()
    cli_executable = Path(cli_path).resolve()
    archive_path = Path(output_zip)
    if not carrier_path.is_file():
        raise FileNotFoundError(f"Stego file not found: {carrier_path}")
    if not cli_executable.is_file():
        raise FileNotFoundError(f"Packaged CLI not found: {cli_executable}")
    if paths_refer_to_same_file(archive_path, carrier_path) or paths_refer_to_same_file(
        archive_path, cli_executable
    ):
        raise ValueError("Portable decoder output must differ from its input files")

    carrier_token = object()
    output_token = object()
    requires_prng_key = False
    extension = carrier_path.suffix.lower()
    if extension == ".png":
        command_parts: list[object] = [
            "decode",
            "--image",
            carrier_token,
            "--out",
            output_token,
        ]
        if method:
            command_parts.extend(["--method", method])
        if method in {"lsb-prng", "lsb-match-prng"}:
            requires_prng_key = True
    elif extension in AUDIO_EXTS:
        command_parts = [
            "audio-decode",
            "--audio",
            carrier_token,
            "--out",
            output_token,
        ]
    elif extension in VIDEO_EXTS or extension in MP4_CONTAINER_EXTS:
        if frame is None:
            command_parts = [
                "video-decode",
                "--video",
                carrier_token,
                "--out",
                output_token,
            ]
        else:
            if extension not in VIDEO_FRAME_FILE_EXTENSIONS or frame < 0:
                raise ValueError(
                    "Frame decoding requires a video file and non-negative index"
                )
            command_parts = [
                "video-frame-decode",
                "--video",
                carrier_token,
                "--frame",
                str(frame),
                "--out",
                output_token,
            ]
            if method:
                command_parts.extend(["--method", method])
            if method in {"lsb-prng", "lsb-match-prng"}:
                requires_prng_key = True
    elif extension == ".pdf":
        command_parts = ["pdf-decode", "--pdf", carrier_token, "--out", output_token]
    else:
        raise ValueError(
            f"Unsupported stego file type: {extension or '(no extension)'}"
        )

    command_expression = ", ".join(
        "str(target)"
        if part is carrier_token
        else "str(output)"
        if part is output_token
        else repr(part)
        for part in command_parts
    )
    cli_name = cli_executable.name
    carrier_name = carrier_path.name
    runner = (
        "from getpass import getpass\n"
        "import json\n"
        "from pathlib import Path\n"
        "import subprocess\n"
        "import sys\n\n"
        "root = Path(__file__).resolve().parent\n"
        f"cli = root / {cli_name!r}\n"
        f"target = root / {carrier_name!r}\n"
        "credentials = {'password': getpass('Password (leave blank if none): ')}\n"
        + (
            "prng_key = getpass('PRNG key: ')\n"
            "if not prng_key:\n"
            "    raise SystemExit('A PRNG key is required for this carrier.')\n"
            "credentials['prng_key'] = prng_key\n"
            if requires_prng_key
            else ""
        )
        + "index = 0\n"
        "while True:\n"
        "    name = 'decoded_output.bin' if index == 0 else f'decoded_output-{index}.bin'\n"
        "    output = root / name\n"
        "    try:\n"
        "        with output.open('xb'):\n"
        "            pass\n"
        "    except FileExistsError:\n"
        "        index += 1\n"
        "        continue\n"
        "    break\n"
        f"arguments = [{command_expression}]\n"
        "arguments.append('--credentials-stdin')\n"
        "try:\n"
        "    result = subprocess.run(\n"
        "        [str(cli), *arguments], input=json.dumps(credentials), text=True, check=False\n"
        "    )\n"
        "except BaseException:\n"
        "    try:\n"
        "        output.unlink()\n"
        "    except FileNotFoundError:\n"
        "        pass\n"
        "    raise\n"
        "if result.returncode == 0:\n"
        "    print(f'Decoded output saved to: {output}')\n"
        "else:\n"
        "    try:\n"
        "        output.unlink()\n"
        "    except FileNotFoundError:\n"
        "        pass\n"
        "raise SystemExit(result.returncode)\n"
    )
    readme = (
        "Frozen portable decoder\n"
        "=======================\n\n"
        f"This archive includes the standalone {cli_name} binary and the carrier. The binary is\n"
        "self-contained and does not need Python or package dependencies. The optional\n"
        "`run_decode.py` convenience launcher prompts for credentials and invokes that binary;\n"
        "running the launcher itself requires Python. Secrets are not stored in this archive or\n"
        "passed as process arguments. Decoded data is written to a uniquely named\n"
        "decoded_output*.bin file so existing results are preserved.\n"
    )
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        bundle.write(cli_executable, arcname=cli_name)
        bundle.write(carrier_path, arcname=carrier_name)
        bundle.writestr("run_decode.py", runner)
        bundle.writestr("README.txt", readme)


def build_frozen_file_association_registry(cli_path: str | Path) -> str:
    """Build a Windows registry file that invokes the packaged CLI directly."""
    cli = str(Path(cli_path))
    command = f'"{cli}" decode --image "%1" --out "%1.decoded"'
    registry_command = command.replace("\\", "\\\\").replace('"', '\\"')
    return (
        "Windows Registry Editor Version 5.00\n\n"
        "[HKEY_CLASSES_ROOT\\.stgimg]\n"
        '@="StegImageFile"\n\n'
        "[HKEY_CLASSES_ROOT\\StegImageFile]\n"
        '@="Steganography Image"\n\n'
        "[HKEY_CLASSES_ROOT\\StegImageFile\\shell\\open\\command]\n"
        f'@="{registry_command}"\n'
    )


def build_portable_decoder_action(
    stego_path: str,
    output_path: str,
    *,
    frozen: bool | None = None,
    cli_path: str | Path | None = None,
    method: str | None = None,
    prng_key: str | None = None,
    password: str | None = None,
    frame: int | str | None = None,
) -> list[str] | None:
    """Build a source command or create a frozen decoder archive directly."""
    use_frozen_cli = getattr(sys, "frozen", False) if frozen is None else frozen
    if not use_frozen_cli:
        return build_portable_decoder_command(
            stego_path,
            output_path,
            method=method,
            frame=frame,
        )

    parsed_frame = None if frame in (None, "") else int(frame)
    if parsed_frame is not None and parsed_frame < 0:
        raise ValueError("Video frame index must be non-negative")
    build_frozen_portable_decoder(
        stego_path,
        output_path,
        cli_path=cli_path or packaged_cli_path(),
        method=method,
        frame=parsed_frame,
    )
    return None


def build_file_association_action(
    output_path: str,
    *,
    frozen: bool | None = None,
    cli_path: str | Path | None = None,
) -> list[str] | str:
    """Build a source CLI command or frozen registry content for the packaged CLI."""
    use_frozen_cli = getattr(sys, "frozen", False) if frozen is None else frozen
    if use_frozen_cli:
        return build_frozen_file_association_registry(cli_path or packaged_cli_path())
    return build_file_association_command(output_path)


def plan_batch_output_paths(
    files: Sequence[str], output_dir: str, operation: str
) -> list[Path]:
    """Return deterministic, distinct output paths that preserve prior files."""
    suffixes = {"encode": ("_stego", ".png"), "decode": ("_decoded", ".bin")}
    if operation not in suffixes:
        raise ValueError(f"Unsupported batch operation: {operation}")
    root = Path(output_dir)
    if not root.is_dir():
        raise NotADirectoryError(f"Batch output folder not found: {root}")

    outputs: list[Path] = []
    reserved: set[str] = set()
    suffix, extension = suffixes[operation]
    for source in files:
        base = f"{Path(source).stem}{suffix}"
        candidate = root / f"{base}{extension}"
        sequence = 2
        while True:
            key = str(candidate.resolve()).casefold()
            if key not in reserved and not candidate.exists():
                reserved.add(key)
                outputs.append(candidate)
                break
            candidate = root / f"{base}_{sequence}{extension}"
            sequence += 1
    return outputs


def run_batch_commands(
    commands: Sequence[Sequence[str]],
    *,
    credential_inputs: Sequence[str | None] | None = None,
    runner: Callable[..., Any] = subprocess.run,
    timeout: int = 600,
    on_progress: Callable[[int, int], None] | None = None,
    on_finished: Callable[[Exception | None], None] | None = None,
    destinations: Sequence[Path] | None = None,
) -> Exception | None:
    """Run a batch with timeouts and an unconditional finish callback."""
    error: Exception | None = None
    try:
        if credential_inputs is not None and len(credential_inputs) != len(commands):
            raise ValueError("Each batch command must have one credential input")
        if destinations is not None and len(destinations) != len(commands):
            raise ValueError("Each batch command must have one destination")
        total = len(commands)
        for index, command in enumerate(commands, start=1):
            if destinations is not None and destinations[index - 1].exists():
                raise FileExistsError(
                    f"Batch output already exists: {destinations[index - 1]}"
                )
            run_options: dict[str, Any] = {
                "capture_output": True,
                "text": True,
                "timeout": timeout,
            }
            if credential_inputs is not None:
                credential_input = credential_inputs[index - 1]
                if credential_input is not None:
                    run_options["input"] = credential_input
            result = runner(list(command), **run_options)
            if result.returncode != 0:
                detail = (result.stderr or result.stdout or "").strip()
                raise RuntimeError(detail or f"Command exited with {result.returncode}")
            if on_progress is not None:
                on_progress(index, total)
    except Exception as exc:
        error = exc
    finally:
        if on_finished is not None:
            on_finished(error)

    if error is not None and on_finished is None:
        raise error
    return error


def apply_stored_suffixes(destinations: Sequence[Path], metadata_dir: Path) -> None:
    """Give batch-decoded files the extension their payload was stored with."""
    for index, destination in enumerate(destinations):
        try:
            details = json.loads(
                (metadata_dir / f"{index}.json").read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            continue
        suffix = Path(details.get("filename") or "").suffix
        if not suffix or suffix == destination.suffix or not destination.is_file():
            continue
        renamed = destination.with_suffix(suffix)
        if not renamed.exists():
            try:
                destination.rename(renamed)
            except OSError:
                # The name is a convenience; keep the decoded file as it is.
                continue
