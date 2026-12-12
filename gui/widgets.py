"""Reusable widgets and layout constants."""

from __future__ import annotations

import threading
import time
import tkinter as tk
from dataclasses import dataclass
from pathlib import Path
from queue import Empty, Queue
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Optional, Sequence

from PIL import Image

from gui import theme
from gui.services import (
    _make_placeholder_entry_class,
    format_capacity_bytes,
)
from stego import (
    image_capacity_bytes,
)

# Spacing constants - 4px grid system
PADDING_SMALL = 8
PADDING_MEDIUM = 12
PADDING_LARGE = 16
BUTTON_WIDTH = 12
BUTTON_WIDTH_LARGE = 16

PlaceholderEntry = _make_placeholder_entry_class(tk, ttk)


class PasswordEntry(ttk.Frame):
    """Password entry with show/hide toggle."""

    def __init__(self, parent, textvariable=None, **kwargs):
        super().__init__(parent)
        self.var = textvariable or tk.StringVar(master=parent)
        self.showing = False

        self.entry = ttk.Entry(self, textvariable=self.var, show="●", **kwargs)
        self.entry.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.toggle_btn = ttk.Button(
            self, text="Show", width=5, command=self._toggle_visibility
        )
        self.toggle_btn.pack(side=tk.LEFT, padx=(4, 0))

    def _toggle_visibility(self):
        self.showing = not self.showing
        self.entry.config(show="" if self.showing else "●")
        self.toggle_btn.config(text="Hide" if self.showing else "Show")


class CapacityCalculator:
    @staticmethod
    def image_lsb_capacity(path: str) -> int:
        try:
            with Image.open(path) as image:
                return image_capacity_bytes(image.convert("RGB"))
        except (OSError, ValueError):
            return 0

    @staticmethod
    def format_bytes(value: int) -> str:
        return format_capacity_bytes(value)


class PasswordValidator:
    @staticmethod
    def check_strength(password: str) -> tuple[str, str]:
        if not password:
            return ("none", "No password")

        score = 0
        if len(password) >= 12:
            score += 1
        if len(password) >= 20:
            score += 1
        if any(c.isupper() for c in password):
            score += 1
        if any(c.islower() for c in password):
            score += 1
        if any(c.isdigit() for c in password):
            score += 1
        if any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
            score += 1

        levels = {
            0: ("none", "No password"),
            1: ("weak", "Weak"),
            2: ("fair", "Fair"),
            3: ("good", "Good"),
            4: ("strong", "Strong"),
            5: ("strong", "Strong"),
            6: ("very_strong", "Very Strong"),
        }
        return levels.get(score, ("very_strong", "Very Strong"))


class Tooltip:
    def __init__(self, widget: tk.Widget, text: str):
        self.widget = widget
        self.text = text
        self.tip: Optional[tk.Toplevel] = None
        widget.bind("<Enter>", self.show)
        widget.bind("<Leave>", self.hide)

    def show(self, _event=None):
        if self.tip or not self.text:
            return
        x = self.widget.winfo_rootx() + 20
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 10
        self.tip = tip = tk.Toplevel(self.widget)
        tip.wm_overrideredirect(True)
        tip.wm_geometry(f"+{x}+{y}")
        # Tooltips always use a light background for readability
        pal = theme.CURRENT
        tip.configure(bg=pal.accent)
        label = tk.Label(
            tip,
            text=self.text,
            bg=pal.raised,
            fg=pal.text,
            padx=10,
            pady=5,
            relief=tk.FLAT,
            borderwidth=0,
        )
        label.pack(padx=1, pady=1)

    def hide(self, _event=None):
        if self.tip:
            self.tip.destroy()
            self.tip = None


@dataclass
class HistoryItem:
    timestamp: str
    action: str
    status: str
    details: str


class StatusBar(ttk.Frame):
    def __init__(self, parent: tk.Widget):
        super().__init__(parent, relief=tk.FLAT, borderwidth=0)
        self.message = ttk.Label(self, text="Ready", font=("TkDefaultFont", 9))
        self.message.pack(side=tk.LEFT, padx=(PADDING_MEDIUM, PADDING_MEDIUM))

        ttk.Separator(self, orient=tk.VERTICAL).pack(
            side=tk.RIGHT, fill=tk.Y, padx=4
        )

        self.time_label = ttk.Label(self, text="", font=("TkDefaultFont", 9))
        self.time_label.pack(side=tk.RIGHT, padx=(0, PADDING_SMALL))

        self.progress = ttk.Progressbar(self, mode="indeterminate", length=200)
        self.cancel_button = ttk.Button(self, text="Cancel")
        # Shown only while an operation is running

        self.start_time = None

    def set_status(self, text: str, status_type: str = "info") -> None:
        """Set status with optional type (info/success/error/warning)."""
        prefix = ""
        if status_type == "success":
            prefix = "✓ "
        elif status_type == "error":
            prefix = "✗ "
        elif status_type == "warning":
            prefix = "⚠ "
        self.message.config(text=prefix + text)

    def start(self, on_cancel: Callable[[], None] | None = None) -> None:
        if on_cancel is not None:
            self.cancel_button.configure(command=on_cancel)
            self.cancel_button.pack(side=tk.RIGHT, padx=PADDING_SMALL, pady=2)
        self.progress.pack(side=tk.RIGHT, padx=PADDING_SMALL, pady=2)
        self.progress.start(10)
        self.start_time = time.time()
        self._update_elapsed()

    def stop(self) -> None:
        self.progress.stop()
        self.progress.pack_forget()
        self.cancel_button.pack_forget()
        self.start_time = None
        self.time_label.config(text="")

    def _update_elapsed(self):
        if self.start_time:
            elapsed = int(time.time() - self.start_time)
            mins, secs = divmod(elapsed, 60)
            self.time_label.config(text=f"{mins:02d}:{secs:02d}")
            self.after(1000, self._update_elapsed)


class FormPage(ttk.Frame):
    """Scrollable fields above a footer that keeps the action in view."""

    def __init__(self, parent: tk.Misc):
        super().__init__(parent)
        self.footer = ttk.Frame(self)
        self.footer.pack(side=tk.BOTTOM, fill=tk.X, padx=PADDING_SMALL)
        ttk.Separator(self, orient=tk.HORIZONTAL).pack(side=tk.BOTTOM, fill=tk.X)
        scroll = theme.ScrollFrame(self)
        scroll.pack(side=tk.TOP, fill=tk.BOTH, expand=True)
        self.interior = scroll.interior


METHOD_LABELS = {
    "auto": "Automatic",
    "lsb-secure": "Password-scattered",
    "lsb": "Sequential",
    "lsb-prng": "Scattered (needs key)",
    "lsb-match-prng": "Scattered, subtle (needs key)",
}
KEYED_METHODS = ("lsb-prng", "lsb-match-prng")
ALL_METHODS = tuple(METHOD_LABELS)
HEADER_METHODS = ("lsb", *KEYED_METHODS)  # those with a readable header


def method_arguments(method: str) -> list[str]:
    """CLI arguments for a picker value; automatic means no ``--method``."""
    return [] if method == "auto" else ["--method", method]


class MethodPicker(ttk.Frame):
    """Plain-language method menu; shows the key field only when it is used.

    ``method_var`` keeps holding the command-line value.
    """

    def __init__(
        self,
        parent: tk.Misc,
        method_var: tk.StringVar,
        key_var: tk.StringVar,
        methods: Sequence[str] = ALL_METHODS,
    ):
        super().__init__(parent)
        self.method_var = method_var
        self._label_var = tk.StringVar(master=self)
        ttk.Label(self, text="Method").pack(side=tk.LEFT)
        self.box = ttk.Combobox(
            self,
            textvariable=self._label_var,
            state="readonly",
            values=[METHOD_LABELS[method] for method in methods],
            width=28,
        )
        self.box.pack(side=tk.LEFT, padx=PADDING_SMALL)
        self.key_frame = ttk.Frame(self)
        ttk.Label(self.key_frame, text="Key").pack(side=tk.LEFT)
        ttk.Entry(self.key_frame, textvariable=key_var, show="●", width=22).pack(
            side=tk.LEFT, padx=PADDING_SMALL
        )
        self._by_label = {METHOD_LABELS[method]: method for method in methods}
        self.box.bind("<<ComboboxSelected>>", self._chosen)
        method_var.trace_add("write", lambda *_: self._show())
        self._show()

    def _chosen(self, _event: Any = None) -> None:
        self.method_var.set(self._by_label[self._label_var.get()])

    def _show(self) -> None:
        method = self.method_var.get()
        self._label_var.set(METHOD_LABELS.get(method, method))
        if method in KEYED_METHODS:
            self.key_frame.pack(side=tk.LEFT, padx=(PADDING_SMALL, 0))
        else:
            self.key_frame.pack_forget()


class CapacityBar(ttk.Frame):
    """Used against available space, red when the payload does not fit."""

    def __init__(self, parent: tk.Misc, text_var: tk.StringVar):
        super().__init__(parent)
        self.bar = ttk.Progressbar(self, mode="determinate", maximum=100)
        self.bar.pack(fill=tk.X)
        ttk.Label(self, textvariable=text_var, style="Muted.TLabel").pack(anchor=tk.W)

    def show(self, ratio: float | None, fits: bool = True) -> None:
        style = ttk.Style(self)
        style.configure("Over.Horizontal.TProgressbar", background="#C0392B")
        self.bar.configure(
            value=0 if ratio is None else min(100.0, ratio * 100),
            style="Horizontal.TProgressbar" if fits else "Over.Horizontal.TProgressbar",
        )


class ResultPanel(ttk.Labelframe):
    """Shows a decoded payload and offers to copy or save it."""

    MAX_TEXT_BYTES = 256 * 1024

    def __init__(self, parent: tk.Misc):
        super().__init__(parent, text="Decoded data")
        self.data: bytes | None = None
        self.filename: str | None = None
        self.summary = tk.StringVar(master=self, value="Nothing decoded yet")
        ttk.Label(self, textvariable=self.summary, style="Muted.TLabel").pack(
            anchor=tk.W, padx=PADDING_SMALL, pady=(PADDING_SMALL, 0)
        )
        self.text = tk.Text(
            self, height=8, wrap=tk.WORD, state=tk.DISABLED, **theme.text_options()
        )
        self.text.pack(fill=tk.BOTH, expand=True, padx=PADDING_SMALL, pady=4)
        row = ttk.Frame(self)
        row.pack(fill=tk.X, padx=PADDING_SMALL, pady=(0, PADDING_SMALL))
        self.copy_button = ttk.Button(row, text="Copy", command=self._copy)
        self.copy_button.pack(side=tk.LEFT)
        self.save_button = ttk.Button(row, text="Save As…", command=self._save)
        self.save_button.pack(side=tk.LEFT, padx=PADDING_SMALL)
        self.clear()

    @classmethod
    def as_text(cls, data: bytes) -> str | None:
        if len(data) > cls.MAX_TEXT_BYTES or b"\0" in data:
            return None
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def _set_text(self, value: str) -> None:
        self.text.configure(state=tk.NORMAL)
        self.text.delete("1.0", tk.END)
        self.text.insert("1.0", value)
        self.text.configure(state=tk.DISABLED)

    def clear(self) -> None:
        self.data = self.filename = None
        self.summary.set("Nothing decoded yet")
        self._set_text("")
        self.copy_button.state(["disabled"])
        self.save_button.state(["disabled"])

    def show(self, data: bytes, filename: str | None, comment: str = "") -> None:
        self.clear()
        self.data, self.filename = data, filename
        parts = [format_capacity_bytes(len(data))]
        if filename:
            parts.append(filename)
        if comment:
            parts.append(f"Comment: {comment}")
        text = self.as_text(data)
        if text is None:
            parts.append("not shown as text; use Save As")
        else:
            self._set_text(text)
            self.copy_button.state(["!disabled"])
        self.summary.set("  •  ".join(parts))
        self.save_button.state(["!disabled"])

    def _copy(self) -> None:
        text = None if self.data is None else self.as_text(self.data)
        if text is not None:
            self.clipboard_clear()
            self.clipboard_append(text)

    def _save(self) -> None:
        if self.data is None:
            return
        path = filedialog.asksaveasfilename(initialfile=self.filename or "decoded.bin")
        if not path:
            return
        data = self.data
        self.save_button.state(["disabled"])
        outcome: Queue = Queue()

        def write() -> None:
            try:
                Path(path).write_bytes(data)
                outcome.put(None)
            except OSError as exc:
                outcome.put(exc)

        def poll() -> None:
            try:
                error = outcome.get_nowait()
            except Empty:
                self.after(40, poll)
                return
            if self.data is data:
                self.save_button.state(["!disabled"])
            if error is not None:
                messagebox.showerror("Error", str(error))

        # A large payload or a slow disk must not freeze the window.
        # Not a daemon: closing the window must not leave a half-written file.
        threading.Thread(target=write).start()
        self.after(40, poll)
