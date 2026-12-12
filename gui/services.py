"""Toolkit-independent behaviour: capacity, previews, drag and drop, help."""

from __future__ import annotations

import math
import threading
from dataclasses import dataclass
from pathlib import Path
from queue import Empty, Queue
from typing import Any, Callable

import imageio.v2 as imageio
from mutagen import File as MutagenFile
from PIL import Image, ImageChops, ImageStat

from gui.constants import (
    AUDIO_FILE_EXTENSIONS,
    IMAGE_FILE_EXTENSIONS,
    VIDEO_FILE_EXTENSIONS,
)
from stego import (
    DEFAULT_NONCE_LEN,
    DEFAULT_SALT_LEN,
    apply_metadata,
    estimate_stego_payload_size,
    image_capacity_bytes,
)
from stego.core import MAX_DECOMPRESSED_PAYLOAD_BYTES, build_metadata
from stego.detect import lsb_pair_chi_square
from stego.secure import OVERHEAD_BYTES as SECURE_OVERHEAD_BYTES


def compute_psnr(img_a: Image.Image, img_b: Image.Image) -> float:
    """Calculate RGB PSNR from per-sample mean squared error."""
    if img_a.size != img_b.size:
        raise ValueError("Images must have the same size for PSNR comparison.")
    diff = ImageChops.difference(img_a.convert("RGB"), img_b.convert("RGB"))
    mean_squared_error = sum(value * value for value in ImageStat.Stat(diff).rms) / 3
    if mean_squared_error == 0:
        return math.inf
    return 10 * math.log10((255**2) / mean_squared_error)


def get_quick_help_text() -> str:
    return """Steganography Suite - Quick Help

Keyboard Shortcuts:
  Ctrl+O: Open file
  Ctrl+S: Quick save
  Ctrl+H: View history
  Ctrl+,: Settings
  F1: Help

Workflow:
1. Hide Data: Embed data in image pixels or video frames
2. Reveal Data: Extract data from supported files
3. Audio, video, and PDF modes store data in visible metadata, not steganography;
   payload presence is visible, and contents are readable unless password encryption is used
4. Batch Operations: Process multiple images at once
5. Analysis & Tools: Analyze images and look for steganography indicators

Tips:
- Use PNG format for image output to preserve pixel data
- Enable encryption for sensitive data
- With a password, Automatic scatters the data and writes no readable header
- The keyed scattered methods need the same key to decode
- Check capacity before embedding large files
"""


def _tk_file_patterns(extensions: tuple[str, ...]) -> str:
    return " ".join(f"*{extension}" for extension in extensions)


def _media_filetypes(label: str, extensions: tuple[str, ...]) -> list[tuple[str, str]]:
    return [(f"{label} files", _tk_file_patterns(extensions)), ("All Files", "*.*")]


def _select_carrier_for_path(
    path: str | Path,
    *,
    carrier_vars: dict[str, Any],
    outer_notebook: Any,
    hide_data_tab: Any,
    carrier_notebook: Any,
    carrier_tabs: dict[str, Any],
) -> bool:
    """Populate and select the Hide Data carrier tab matching a file path."""
    path_text = str(path)
    extension = Path(path_text).suffix.lower()
    if extension in IMAGE_FILE_EXTENSIONS:
        kind = "image"
    elif extension == ".pdf":
        kind = "pdf"
    elif extension in VIDEO_FILE_EXTENSIONS and extension not in {
        ".m4a",
        ".m4b",
        ".m4p",
    }:
        kind = "video"
    elif extension in AUDIO_FILE_EXTENSIONS:
        kind = "audio"
    else:
        return False

    carrier_vars[kind].set(path_text)
    outer_notebook.select(hide_data_tab)
    carrier_notebook.select(carrier_tabs[kind])
    return True


def _dialog_background(style: Any, *, dark_mode: bool) -> str:
    """Return a dialog background from the active ttk theme or portable fallback."""
    from gui import theme as _theme

    return _theme.CURRENT.bg


@dataclass(frozen=True)
class ImageCapacityEstimate:
    available_bytes: int
    required_bytes: int
    fits: bool


@dataclass(frozen=True)
class ImageCapacityRequest:
    cover_path: str
    payload_file_path: str
    message: str
    password: str | None
    compress: bool
    comment: str | None
    expires: str | None
    method: str = "lsb"

    @property
    def secure(self) -> bool:
        return self.method == "lsb-secure" or (
            self.method == "auto" and bool(self.password)
        )


class CapacityMessage(str):
    """The status line, carrying the numbers behind the usage bar."""

    ratio: float
    fits: bool

    def __new__(cls, text: str, estimate: ImageCapacityEstimate) -> "CapacityMessage":
        message = super().__new__(cls, text)
        message.ratio = (
            estimate.required_bytes / estimate.available_bytes
            if estimate.available_bytes
            else 1.0
        )
        message.fits = estimate.fits
        return message


def estimate_image_capacity(
    image: Image.Image,
    plaintext: bytes,
    *,
    password: str | None,
    compress: bool,
    comment: str | None,
    expires: str | None,
) -> ImageCapacityEstimate:
    """Compare the exact envelope estimate with available RGB LSB bytes."""
    metadata = None
    if comment or expires:
        metadata = {"comment": comment or "", "expires": expires or ""}
    available_bytes = image_capacity_bytes(image)
    required_bytes = estimate_stego_payload_size(
        plaintext,
        encrypted=bool(password),
        compress=compress,
        metadata=metadata,
    )
    return ImageCapacityEstimate(
        available_bytes=available_bytes,
        required_bytes=required_bytes,
        fits=required_bytes <= available_bytes,
    )


def _secure_estimate(
    estimate: ImageCapacityEstimate, encrypted: bool
) -> ImageCapacityEstimate:
    """Convert a sequential-envelope size to the lsb-secure layout."""
    sequential_overhead = 12 + (
        DEFAULT_SALT_LEN + DEFAULT_NONCE_LEN + 16 if encrypted else 0
    )
    required = estimate.required_bytes - sequential_overhead + SECURE_OVERHEAD_BYTES
    return ImageCapacityEstimate(
        available_bytes=estimate.available_bytes,
        required_bytes=required,
        fits=required <= estimate.available_bytes,
    )


def estimate_image_capacity_message(request: ImageCapacityRequest) -> str:
    """Read inputs and compute the capacity display message off the Tk thread."""
    payload_path = (
        Path(request.payload_file_path) if request.payload_file_path else None
    )
    if payload_path is not None and not payload_path.is_file():
        raise ValueError(f"Payload path is not a file: {payload_path}")

    metadata = None
    if request.comment or request.expires:
        metadata = {"comment": request.comment or "", "expires": request.expires or ""}
    metadata_overhead = len(apply_metadata(b"", metadata)[0])

    with Image.open(request.cover_path) as cover_image:
        if payload_path is not None and not request.compress:
            payload_size = payload_path.stat().st_size
            encrypted = bool(request.password)
            base_bytes = (
                12
                + (DEFAULT_SALT_LEN + DEFAULT_NONCE_LEN if encrypted else 0)
                + payload_size
                + (16 if encrypted else 0)
            )
            available_bytes = image_capacity_bytes(cover_image)
            # The encoder stores the file name too, unless that would not fit.
            named = build_metadata(request.comment, request.expires, payload_path.name)
            named_overhead = len(apply_metadata(b"", named)[0])
            # lsb-secure has a different fixed overhead than the sequential
            # envelope, so compare against the layout that will be written.
            layout_saving = (
                12 + (DEFAULT_SALT_LEN + DEFAULT_NONCE_LEN + 16 if encrypted else 0)
                - SECURE_OVERHEAD_BYTES
                if request.secure
                else 0
            )
            if base_bytes + named_overhead - layout_saving <= available_bytes:
                metadata_overhead = named_overhead
            required_bytes = base_bytes + metadata_overhead
            estimate = ImageCapacityEstimate(
                available_bytes=available_bytes,
                required_bytes=required_bytes,
                fits=required_bytes <= available_bytes,
            )
        else:
            if payload_path is not None:
                max_payload_size = MAX_DECOMPRESSED_PAYLOAD_BYTES - metadata_overhead
                if max_payload_size < 0:
                    raise ValueError("Metadata exceeds the compressed payload limit")
                if payload_path.stat().st_size > max_payload_size:
                    raise ValueError(
                        "Payload exceeds the 64 MiB compressed payload limit"
                    )
                with payload_path.open("rb") as payload_file:
                    payload = payload_file.read(max_payload_size + 1)
                if len(payload) > max_payload_size:
                    raise ValueError(
                        "Payload exceeds the 64 MiB compressed payload limit"
                    )
            else:
                payload = request.message.encode("utf-8")
                if (
                    request.compress
                    and len(payload) + metadata_overhead
                    > MAX_DECOMPRESSED_PAYLOAD_BYTES
                ):
                    raise ValueError(
                        "Payload exceeds the 64 MiB compressed payload limit"
                    )
            estimate = estimate_image_capacity(
                cover_image,
                payload,
                password=request.password,
                compress=request.compress,
                comment=request.comment,
                expires=request.expires,
            )
    if request.secure:
        estimate = _secure_estimate(estimate, bool(request.password))
    status = "fits" if estimate.fits else "exceeds capacity"
    return CapacityMessage(
        "Estimated encoded envelope: "
        f"{format_capacity_bytes(estimate.required_bytes)} / "
        "RGB LSB capacity: "
        f"{format_capacity_bytes(estimate.available_bytes)} ({status})",
        estimate,
    )


class AsyncImageCapacityEstimator:
    """Debounce capacity requests and publish only the newest worker result."""

    def __init__(
        self,
        root: Any,
        publish: Callable[[str], None],
        *,
        compute: Callable[
            [ImageCapacityRequest], str
        ] = estimate_image_capacity_message,
        thread_factory: Callable[..., Any] = threading.Thread,
        debounce_ms: int = 150,
    ) -> None:
        self.root = root
        self.publish = publish
        self.compute = compute
        self.thread_factory = thread_factory
        self.debounce_ms = debounce_ms
        self._generation = 0
        self._pending_after_id: Any | None = None
        self._poll_after_id: Any | None = None
        self._active_worker = False
        self._pending_snapshot: tuple[int, ImageCapacityRequest] | None = None
        self._results: Queue[tuple[int, str]] = Queue()

    def request(self, snapshot: ImageCapacityRequest) -> int:
        self._generation += 1
        generation = self._generation
        if self._pending_after_id is not None:
            self.root.after_cancel(self._pending_after_id)
        self._pending_after_id = self.root.after(
            self.debounce_ms, self._start_worker, generation, snapshot
        )
        return generation

    def invalidate(self) -> None:
        """Invalidate pending and running work after the cover is cleared."""
        self._generation += 1
        if self._pending_after_id is not None:
            self.root.after_cancel(self._pending_after_id)
            self._pending_after_id = None
        self._pending_snapshot = None

    def _start_worker(self, generation: int, snapshot: ImageCapacityRequest) -> None:
        if generation != self._generation:
            return
        self._pending_after_id = None
        if self._active_worker:
            self._pending_snapshot = (generation, snapshot)
            return
        self._active_worker = True
        if self._poll_after_id is None:
            self._poll_after_id = self.root.after(25, self._poll_results)
        self.thread_factory(
            target=lambda: self._compute_and_publish(generation, snapshot),
            daemon=True,
        ).start()

    def _compute_and_publish(
        self, generation: int, snapshot: ImageCapacityRequest
    ) -> None:
        try:
            result = self.compute(snapshot)
        except Exception as exc:
            result = f"Capacity estimate unavailable: {exc}"
        self._results.put((generation, result))

    def _poll_results(self) -> None:
        """Drain worker results on Tk's main thread and ignore stale snapshots."""
        self._poll_after_id = None
        while True:
            try:
                generation, result = self._results.get_nowait()
            except Empty:
                break
            self._active_worker = False
            if generation == self._generation:
                self.publish(result)
        pending = self._pending_snapshot
        self._pending_snapshot = None
        if pending is not None and pending[0] == self._generation:
            self._start_worker(*pending)
        elif self._active_worker:
            self._poll_after_id = self.root.after(25, self._poll_results)


def window_size(screen_width: int, screen_height: int) -> tuple[int, int, int, int]:
    """Default and minimum window size that fit on the screen with its panels."""
    width = max(640, min(1280, screen_width - 40))
    height = max(480, min(860, screen_height - 90))
    return width, height, min(900, width), min(560, height)


def clamp_geometry(geometry: str, screen_width: int, screen_height: int) -> str:
    """Keep a saved ``WxH+X+Y`` window inside the current screen."""
    size, plus, position = geometry.partition("+")
    width, height = (int(part) for part in size.split("x"))
    width = min(width, screen_width)
    height = min(height, max(480, screen_height - 60))
    if not plus:
        return f"{width}x{height}"
    x, y = (int(part) for part in position.split("+"))
    x = max(0, min(x, screen_width - width))
    y = max(0, min(y, screen_height - height))
    return f"{width}x{height}+{x}+{y}"


def format_capacity_bytes(value: int) -> str:
    """Format a byte count for capacity feedback."""
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


def normalize_dnd_files(
    data: str | tuple[str, ...] | list[str], widget: Any
) -> list[str]:
    """Parse dropped paths from Tk's Tcl string or converted list result."""
    if not data:
        return []
    if isinstance(data, (tuple, list)):
        return [str(path) for path in data]
    return list(widget.tk.splitlist(data))


def handle_dnd_drop(data: str, widget: Any, variable: Any) -> list[str]:
    """Set a file control to the first path in a Tk drop event."""
    files = normalize_dnd_files(data, widget)
    if files:
        variable.set(files[0])
    return files


def format_pair_chi_square_feedback(statistic: float) -> str:
    return (
        f"Pair-values chi-square (heuristic): {statistic:.2f}. "
        "Pair-value balancing can be consistent with LSB replacement, but this "
        "heuristic does not prove whether hidden data is present and cannot "
        "guarantee undetectability."
    )


def build_image_encode_success_message(output_path: str | Path) -> str:
    """Create the success text and heuristic self-check for an encoded PNG."""
    with Image.open(output_path) as encoded_image:
        statistic = lsb_pair_chi_square(encoded_image)
    return f"Saved PNG: {output_path}\n\n{format_pair_chi_square_feedback(statistic)}"


def get_audio_preview_text(path: str | Path) -> str:
    """Return display text from Mutagen's file-type-detecting API."""
    audio = MutagenFile(path)
    info = getattr(audio, "info", None) if audio else None
    length = getattr(info, "length", None)
    bitrate = getattr(info, "bitrate", None)
    duration = f"{length:.1f}s" if length else "Unknown length"
    rate = f"{bitrate // 1000} kbps" if bitrate else ""
    return f"{Path(path).name}\n{duration} {rate}".strip()


def load_video_preview_frame(path: str | Path) -> Image.Image:
    """Read and detach the first video frame for the Tk preview."""
    reader = imageio.get_reader(str(path))
    try:
        return Image.fromarray(reader.get_data(0)).copy()
    finally:
        reader.close()


def metadata_storage_notice(media_type: str) -> str:
    return (
        f"{media_type} data is stored in visible metadata, not steganography. "
        "Anyone inspecting the metadata can see that a payload is stored. Payload "
        "contents are readable unless AES-GCM encryption was enabled with a password."
    )


def _create_tk_root(tk_module: Any, dnd_module: Any | None) -> tuple[Any, bool]:
    """Create one Tk root and enable tkdnd on that same window when available."""
    root = tk_module.Tk()
    if dnd_module is None:
        return root, False
    try:
        dnd_module.require(root)
    except Exception:
        return root, False
    return root, True


def _make_placeholder_entry_class(tk: Any, ttk: Any) -> type:
    """Create the themed entry class while keeping Tk imports lazy."""

    class PlaceholderEntry(ttk.Entry):
        """Entry widget with placeholder text support."""

        def __init__(self, parent, placeholder="", **kwargs):
            self._string_var = kwargs.pop("textvariable", None)
            super().__init__(parent, **kwargs)
            self.placeholder = placeholder
            from gui import theme as _theme

            self.placeholder_color = _theme.CURRENT.muted
            self.default_color = _theme.CURRENT.text
            self._has_placeholder = False
            self._ignore_trace = False

            if self._string_var:
                self._string_var.trace_add("write", self._on_var_changed)

            initial_value = self._string_var.get() if self._string_var else ""
            if initial_value:
                self.insert(0, initial_value)
                self.config(foreground=self.default_color)
            elif placeholder:
                self._show_placeholder()

            self.bind("<FocusIn>", self._on_focus_in)
            self.bind("<FocusOut>", self._on_focus_out)
            self.bind("<KeyRelease>", self._on_key_release)

        def _on_var_changed(self, *_args):
            """Reflect writes made directly to the StringVar in the entry."""
            if self._ignore_trace or not self._string_var:
                return

            value = self._string_var.get()
            if not value:
                if not self._has_placeholder:
                    self.delete(0, tk.END)
                    self._show_placeholder()
                return

            if self._has_placeholder or self.get() != value:
                self.delete(0, tk.END)
                self._has_placeholder = False
                self.insert(0, value)
            self.config(foreground=self.default_color)

        def _on_key_release(self, *_args):
            """Update StringVar when user types (without placeholder)."""
            if not self._has_placeholder and self._string_var:
                self._ignore_trace = True
                self._string_var.set(self.get())
                self._ignore_trace = False

        def _show_placeholder(self, *_args):
            if not self.get():
                self._has_placeholder = True
                self.insert(0, self.placeholder)
                self.config(foreground=self.placeholder_color)
                if self._string_var:
                    self._ignore_trace = True
                    self._string_var.set("")
                    self._ignore_trace = False

        def _on_focus_in(self, *_args):
            if self._has_placeholder:
                self.delete(0, tk.END)
                self.config(foreground=self.default_color)
                self._has_placeholder = False

        def _on_focus_out(self, *_args):
            if not self._has_placeholder and self._string_var:
                self._ignore_trace = True
                self._string_var.set(self.get())
                self._ignore_trace = False

            if not self.get():
                self._show_placeholder()

        def get_value(self):
            """Get the actual value, returning empty string if showing placeholder."""
            if self._has_placeholder:
                return ""
            return self.get()

    return PlaceholderEntry
