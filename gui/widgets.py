"""Reusable widgets and layout constants."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional
import tkinter as tk
from tkinter import ttk

from PIL import Image

from stego import (
    image_capacity_bytes,
)
from gui import theme
from gui.services import (
    format_capacity_bytes,
    _make_placeholder_entry_class,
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
            self, text="👁", width=3, command=self._toggle_visibility
        )
        self.toggle_btn.pack(side=tk.LEFT, padx=(4, 0))

    def _toggle_visibility(self):
        self.showing = not self.showing
        self.entry.config(show="" if self.showing else "●")
        self.toggle_btn.config(text="👁" if not self.showing else "✕")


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

    def start(self) -> None:
        self.progress.pack(side=tk.RIGHT, padx=PADDING_SMALL, pady=2)
        self.progress.start(10)
        self.start_time = time.time()
        self._update_elapsed()

    def stop(self) -> None:
        self.progress.stop()
        self.progress.pack_forget()
        self.start_time = None
        self.time_label.config(text="")

    def _update_elapsed(self):
        if self.start_time:
            elapsed = int(time.time() - self.start_time)
            mins, secs = divmod(elapsed, 60)
            self.time_label.config(text=f"{mins:02d}:{secs:02d}")
            self.after(1000, self._update_elapsed)
