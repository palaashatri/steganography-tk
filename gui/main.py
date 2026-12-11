"""GUI entry point for Steganography Suite.

Native macOS/Windows/Linux interface using tk/ttk. Helpers are re-exported here
for existing callers; their code lives in the sibling modules.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Sequence

# Add parent directory to path to find stego module (development mode only)
# PyInstaller bundles everything, so this is only needed when running from source
if not getattr(sys, "frozen", False):
    sys.path.insert(0, str(Path(__file__).parent.parent))

from gui import branding
from gui.constants import (
    IMAGE_FILE_EXTENSIONS,
    AUDIO_FILE_EXTENSIONS,
    VIDEO_FILE_EXTENSIONS,
    VIDEO_FRAME_FILE_EXTENSIONS,
    SUPPORTED_FILE_EXTENSIONS,
    PORTABLE_DECODER_CREDENTIAL_NOTICE,
)
from gui.vault import (
    load_encrypted_vault,
    _VAULT_THREAD_LOCK,
    _lock_encrypted_vault,
    _write_encrypted_vault,
    save_encrypted_vault,
    _sanitize_plaintext_templates,
    load_plaintext_templates,
    save_plaintext_templates,
    template_values_for_load,
)
from gui.commands import (
    build_secret_command,
    build_image_decode_command,
    payload_source_arguments,
    packaged_cli_path,
    build_cli_command,
    build_qr_command,
    build_portable_decoder_command,
    build_file_association_command,
    build_metadata_encode_command,
    build_metadata_decode_command,
    build_frozen_portable_decoder,
    build_frozen_file_association_registry,
    build_portable_decoder_action,
    build_file_association_action,
    plan_batch_output_paths,
    run_batch_commands,
)
from gui.services import (
    compute_psnr,
    get_quick_help_text,
    _tk_file_patterns,
    _media_filetypes,
    _select_carrier_for_path,
    _dialog_background,
    ImageCapacityEstimate,
    ImageCapacityRequest,
    estimate_image_capacity,
    estimate_image_capacity_message,
    AsyncImageCapacityEstimator,
    format_capacity_bytes,
    normalize_dnd_files,
    handle_dnd_drop,
    format_pair_chi_square_feedback,
    build_image_encode_success_message,
    get_audio_preview_text,
    load_video_preview_frame,
    metadata_storage_notice,
    _create_tk_root,
    _make_placeholder_entry_class,
)


def run_gui_self_check() -> None:
    """Import packaged runtime dependencies and initialize Tcl without opening Tk."""
    import importlib

    modules = (
        "tkinter",
        "tkinter.ttk",
        "tkinter.filedialog",
        "tkinter.messagebox",
        "PIL.ImageTk",
        "PIL.ImageSequence",
        "mutagen.id3",
        "mutagen.mp4",
        "pypdf",
        "imageio.v2",
        "imageio_ffmpeg",
        "stego",
    )
    for module in modules:
        importlib.import_module(module)
    import tkinter

    interpreter = tkinter.Tcl()
    interpreter.call("info", "patchlevel")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the noninteractive package smoke check or start the desktop UI."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["--self-check"]:
        run_gui_self_check()
        output = getattr(sys, "stdout", None)
        if output is not None:
            output.write("GUI self-check passed\n")
        return 0
    if arguments:
        raise SystemExit("Usage: stego-gui [--self-check]")
    gui_main()
    return 0


def gui_main() -> None:
    # Import tkinter here to avoid module-level initialization
    import tkinter as tk

    from gui.window import SteganographyGUI

    # Try to import tkinterdnd2
    try:
        from tkinterdnd2 import TkinterDnD
    except Exception:
        TkinterDnD = None

    branding.prepare_macos_app_name()
    root, dnd_available = _create_tk_root(tk, TkinterDnD)

    root.title(branding.APP_NAME)
    SteganographyGUI(root, dnd_available)
    root.mainloop()


if __name__ == "__main__":
    raise SystemExit(main())
