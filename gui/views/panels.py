"""Previews, history and shared form rows."""

from __future__ import annotations

import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk
from typing import Any, Callable

from PIL import Image, ImageTk
from pypdf import PdfReader

from gui.services import (
    get_audio_preview_text,
    handle_dnd_drop,
    load_video_preview_frame,
)
from gui.widgets import (
    HistoryItem,
)

try:
    from tkinterdnd2 import DND_FILES
except Exception:
    DND_FILES = None

from queue import Empty, Queue

PREVIEW_DEBOUNCE_MS = 150


class PanelsMixin:
    """Previews, history and shared form rows."""

    def _background(
        self, work: Callable[[], Any], done: Callable[[Any, Exception | None], None]
    ) -> None:
        """Run ``work`` off the UI thread and hand its result back on it."""
        results: Queue = Queue()

        def run() -> None:
            try:
                results.put((work(), None))
            except Exception as exc:
                results.put((None, exc))

        def poll() -> None:
            try:
                value, error = results.get_nowait()
            except Empty:
                self.root.after(40, poll)
                return
            done(value, error)

        threading.Thread(target=run, daemon=True).start()
        self.root.after(40, poll)

    def _preview(
        self,
        kind: str,
        label: ttk.Label,
        path: str,
        load: Callable[[str], Any],
    ) -> None:
        """Load a preview in the background; only the newest request is shown.

        Edits are debounced, and at most one load per kind runs at a time with
        one newer request waiting, so typing a path cannot pile up workers.
        """
        generation = self._background_generation.get(kind, 0) + 1
        self._background_generation[kind] = generation
        timer = self._preview_timers.pop(kind, None)
        if timer is not None:
            self.root.after_cancel(timer)
        self._preview_pending.pop(kind, None)
        if not path:
            label.configure(text=f"No {'PDF' if kind == 'pdf' else kind} selected")
            if kind in ("image", "video"):
                label.configure(image="")
                setattr(self, f"_preview_{kind}_ref", None)
            return
        # Drop the previous picture so a stale one is never shown for the new file.
        label.configure(text="Loading preview…")
        if kind in ("image", "video"):
            label.configure(image="")
            setattr(self, f"_preview_{kind}_ref", None)
        self._preview_timers[kind] = self.root.after(
            PREVIEW_DEBOUNCE_MS,
            lambda: self._start_preview(kind, label, path, load, generation),
        )

    def _start_preview(
        self,
        kind: str,
        label: ttk.Label,
        path: str,
        load: Callable[[str], Any],
        generation: int,
    ) -> None:
        self._preview_timers.pop(kind, None)
        if generation != self._background_generation[kind]:
            return
        if kind in self._preview_active:
            self._preview_pending[kind] = (label, path, load, generation)
            return
        self._preview_active.add(kind)

        def done(result: Any, error: Exception | None) -> None:
            self._preview_active.discard(kind)
            pending = self._preview_pending.pop(kind, None)
            if generation == self._background_generation[kind]:
                self._show_preview(kind, label, result, error)
            if pending is not None:
                self._start_preview(kind, *pending)

        self._background(lambda: load(path), done)

    def _show_preview(
        self, kind: str, label: ttk.Label, result: Any, error: Exception | None
    ) -> None:
        if error is not None:
            label.configure(text="Preview unavailable")
            if kind in ("image", "video"):
                label.configure(image="")
                setattr(self, f"_preview_{kind}_ref", None)
        elif isinstance(result, str):
            label.configure(text=result)
        else:
            photo = ImageTk.PhotoImage(result)
            label.configure(image=photo, text="")
            setattr(self, f"_preview_{kind}_ref", photo)

    def _refresh_preview(self) -> None:
        """Preview the form that is on screen, not whichever one was edited last."""
        for entry, var, on_change in self._preview_fields:
            try:
                visible = entry.winfo_viewable()
            except tk.TclError:
                continue
            if visible:
                on_change(var.get())
                return

    def _update_image_preview(self, path: str) -> None:
        def load(source: str):
            image = Image.open(source)
            image.thumbnail((260, 200))
            return image

        self._preview("image", self.preview_image, path, load)

    def _update_audio_preview(self, path: str) -> None:
        self._preview("audio", self.preview_audio, path, get_audio_preview_text)

    def _update_video_preview(self, path: str) -> None:
        def load(source: str):
            image = load_video_preview_frame(source)
            image.thumbnail((260, 160))
            return image

        self._preview("video", self.preview_video, path, load)

    def _update_pdf_preview(self, path: str) -> None:
        def load(source: str) -> str:
            reader = PdfReader(source)
            pages = len(reader.pages)
            snippet = ""
            if pages:
                snippet = reader.pages[0].extract_text() or ""
                snippet = " ".join(snippet.split())[:280]
            info = f"{Path(source).name}\nPages: {pages}"
            return f"{info}\n{snippet}" if snippet else info

        self._preview("pdf", self.preview_pdf, path, load)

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
        if on_change is not None:
            self._preview_fields.append((entry, var, on_change))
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
            # The dialog already asked about replacing an existing file.
            self._confirmed_outputs.add(path)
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
