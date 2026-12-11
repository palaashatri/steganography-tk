"""Previews, history and shared form rows."""

from __future__ import annotations

import time
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, ttk
from PIL import ImageTk

from PIL import Image
from pypdf import PdfReader


from gui.services import (
    handle_dnd_drop,
    get_audio_preview_text,
    load_video_preview_frame,
)
from gui.widgets import (
    HistoryItem,
)

try:
    from tkinterdnd2 import DND_FILES
except Exception:
    DND_FILES = None


class PanelsMixin:
    """Previews, history and shared form rows."""

    def _update_image_preview(self, path: str) -> None:
        if not path:
            self.preview_image.configure(text="No image selected", image="")
            self._preview_image_ref = None
            return
        try:
            img = Image.open(path)
            img.thumbnail((260, 200))
            tk_img = ImageTk.PhotoImage(img)
            self.preview_image.configure(image=tk_img, text="")
            self._preview_image_ref = tk_img
        except Exception:
            self.preview_image.configure(text="Preview unavailable", image="")
            self._preview_image_ref = None

    def _update_audio_preview(self, path: str) -> None:
        if not path:
            self.preview_audio.configure(text="No audio selected")
            return
        try:
            self.preview_audio.configure(text=get_audio_preview_text(path))
        except Exception:
            self.preview_audio.configure(text="Preview unavailable")

    def _update_video_preview(self, path: str) -> None:
        if not path:
            self.preview_video.configure(text="No video selected", image="")
            self._preview_video_ref = None
            return
        try:
            img = load_video_preview_frame(path)
            img.thumbnail((260, 160))
            tk_img = ImageTk.PhotoImage(img)
            self.preview_video.configure(image=tk_img, text="")
            self._preview_video_ref = tk_img
        except Exception:
            self.preview_video.configure(text="Preview unavailable", image="")
            self._preview_video_ref = None

    def _update_pdf_preview(self, path: str) -> None:
        if not path:
            self.preview_pdf.configure(text="No PDF selected")
            return
        try:
            reader = PdfReader(path)
            pages = len(reader.pages)
            snippet = ""
            if pages:
                snippet = reader.pages[0].extract_text() or ""
                snippet = " ".join(snippet.split())[:280]
            name = Path(path).name
            info = f"{name}\nPages: {pages}"
            if snippet:
                info += f"\n{snippet}"
            self.preview_pdf.configure(text=info)
        except Exception:
            self.preview_pdf.configure(text="Preview unavailable")

    def _build_history_tab(self, parent: ttk.Frame) -> None:
        container = ttk.Frame(parent)
        container.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        self.history_view = ttk.Treeview(
            container,
            columns=("time", "action", "status", "details"),
            show="headings",
        )
        for col, width in [
            ("time", 160),
            ("action", 160),
            ("status", 100),
            ("details", 700),
        ]:
            self.history_view.heading(col, text=col.title())
            self.history_view.column(col, width=width, anchor=tk.W)
        self.history_view.pack(fill=tk.BOTH, expand=True)

        btn_row = ttk.Frame(container)
        btn_row.pack(fill=tk.X, pady=8)
        ttk.Button(btn_row, text="Clear History", command=self._clear_history).pack(
            side=tk.LEFT
        )

    def _file_row(
        self,
        parent: ttk.Frame,
        label: str,
        var: tk.StringVar,
        filetypes=None,
        on_change=None,
    ) -> None:
        row = ttk.Frame(parent)
        row.pack(fill=tk.X, padx=10, pady=6)
        ttk.Label(row, text=label).pack(side=tk.LEFT)
        entry = ttk.Entry(row, textvariable=var)
        entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8)
        ttk.Button(
            row, text="Browse", command=lambda: self._pick_file(var, filetypes)
        ).pack(side=tk.LEFT)

        if on_change is not None:
            var.trace_add("write", lambda *_: on_change(var.get()))

        if self.dnd_available:
            entry.drop_target_register(DND_FILES)
            entry.dnd_bind("<<Drop>>", lambda e: self._handle_drop(e, var))

    def _save_row(
        self,
        parent: ttk.Frame,
        label: str,
        var: tk.StringVar,
        def_ext: str,
        filetypes=None,
    ) -> None:
        row = ttk.Frame(parent)
        row.pack(fill=tk.X, padx=10, pady=6)
        ttk.Label(row, text=label).pack(side=tk.LEFT)
        ttk.Entry(row, textvariable=var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=8
        )
        ttk.Button(
            row,
            text="Save As",
            command=lambda: self._save_file(var, def_ext, filetypes),
        ).pack(side=tk.LEFT)

    def _pick_file(self, var: tk.StringVar, filetypes=None) -> None:
        path = filedialog.askopenfilename(
            filetypes=filetypes or [("All Files", "*.*")]
        )
        if path:
            var.set(path)

    def _save_file(self, var: tk.StringVar, def_ext: str, filetypes=None) -> None:
        path = filedialog.asksaveasfilename(
            defaultextension=def_ext, filetypes=filetypes or [("All Files", "*.*")]
        )
        if path:
            var.set(path)

    def _handle_drop(self, event, var: tk.StringVar) -> None:
        handle_dnd_drop(event.data, event.widget, var)

    def _paste_clipboard(self) -> str:
        try:
            return self.root.clipboard_get()
        except Exception:
            return ""

    def _set_status(self, text: str) -> None:
        self.status.set_status(text)

    def _add_history(self, action: str, status: str, details: str) -> None:
        item = HistoryItem(
            time.strftime("%Y-%m-%d %H:%M:%S"), action, status, details
        )
        self.history.append(item)
        self.history_view.insert(
            "",
            tk.END,
            values=(item.timestamp, item.action, item.status, item.details),
        )

    def _clear_history(self) -> None:
        self.history.clear()
        for row in self.history_view.get_children():
            self.history_view.delete(row)
