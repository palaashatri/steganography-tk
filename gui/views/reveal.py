"""Forms that extract data."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk



from gui import theme
from gui.constants import (
    AUDIO_FILE_EXTENSIONS,
    VIDEO_FILE_EXTENSIONS,
)
from gui.services import (
    _media_filetypes,
    _dialog_background,
)
from gui.widgets import (
    BUTTON_WIDTH_LARGE,
    PADDING_LARGE,
    PADDING_MEDIUM,
    PADDING_SMALL,
    PasswordEntry,
    PlaceholderEntry,
)

try:
    from tkinterdnd2 import DND_FILES
except Exception:
    DND_FILES = None


class RevealMixin:
    """Forms that extract data."""

    def _build_reveal_data_tab(self, parent: ttk.Frame) -> None:
        """Main 'Reveal Data' tab for extraction."""
        sub_notebook = ttk.Notebook(parent)
        sub_notebook.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_SMALL, pady=PADDING_SMALL
        )

        # Clear default tabs
        for tab_id in list(sub_notebook.tabs()):
            sub_notebook.forget(tab_id)

        image_frame = theme.ScrollFrame(sub_notebook)
        audio_frame = theme.ScrollFrame(sub_notebook)
        video_frame = theme.ScrollFrame(sub_notebook)
        pdf_frame = theme.ScrollFrame(sub_notebook)

        sub_notebook.add(image_frame, text="Images")
        sub_notebook.add(audio_frame, text="Audio")
        sub_notebook.add(video_frame, text="Video")
        sub_notebook.add(pdf_frame, text="PDF")

        self._build_image_decode_only(image_frame.interior)
        self._build_audio_decode_only(audio_frame.interior)
        self._build_video_decode_only(video_frame.interior)
        self._build_pdf_decode_only(pdf_frame.interior)

    def _build_image_decode_only(self, parent: ttk.Frame) -> None:
        """Image decode tab (for Reveal Data section)."""
        container = ttk.Frame(parent)
        container.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_MEDIUM, pady=PADDING_MEDIUM
        )

        decode = ttk.Labelframe(container, text="Decode Image")
        decode.pack(fill=tk.X)

        stego_var = tk.StringVar(master=self.root)
        dec_pwd_var = tk.StringVar(master=self.root)
        dec_out_var = tk.StringVar(master=self.root)
        dec_method_var = tk.StringVar(master=self.root, value="lsb")
        dec_prng_var = tk.StringVar(master=self.root)

        self._file_row(
            decode,
            "Stego image",
            stego_var,
            filetypes=[("Images", "*.png *.jpg *.jpeg")],
            on_change=self._update_image_preview,
        )

        dec_method_row = ttk.Frame(decode)
        dec_method_row.pack(fill=tk.X, padx=PADDING_MEDIUM, pady=(0, PADDING_SMALL))
        ttk.Label(dec_method_row, text="Method").pack(side=tk.LEFT)
        ttk.Combobox(
            dec_method_row,
            textvariable=dec_method_var,
            state="readonly",
            values=["lsb", "lsb-prng", "lsb-match-prng"],
            width=18,
        ).pack(side=tk.LEFT, padx=PADDING_SMALL)
        ttk.Label(dec_method_row, text="PRNG key").pack(
            side=tk.LEFT, padx=(PADDING_LARGE, 0)
        )
        PlaceholderEntry(
            dec_method_row,
            textvariable=dec_prng_var,
            width=28,
            placeholder="If PRNG was used",
        ).pack(side=tk.LEFT, padx=PADDING_SMALL)

        ttk.Separator(decode, orient=tk.HORIZONTAL).pack(
            fill=tk.X, padx=PADDING_MEDIUM, pady=PADDING_SMALL
        )

        ttk.Label(decode, text="Password (if needed)").pack(
            anchor=tk.W, padx=PADDING_MEDIUM
        )
        pwd_frame = PasswordEntry(decode, textvariable=dec_pwd_var)
        pwd_frame.pack(fill=tk.X, padx=PADDING_MEDIUM, pady=(0, PADDING_SMALL))

        self._save_row(
            decode,
            "Output file",
            dec_out_var,
            def_ext=".bin",
            filetypes=[("All Files", "*.*")],
        )

        ttk.Button(
            decode,
            text="Extract Data",
            style="Primary.TButton",
            width=BUTTON_WIDTH_LARGE,
            command=lambda: self._decode_image(
                stego_var.get(),
                dec_pwd_var.get(),
                dec_out_var.get(),
                dec_method_var.get(),
                dec_prng_var.get(),
            ),
        ).pack(
            anchor=tk.W, padx=PADDING_MEDIUM, pady=(PADDING_SMALL, PADDING_MEDIUM)
        )

    def _build_audio_decode_only(self, parent: ttk.Frame) -> None:
        """Audio decode tab."""
        filetypes = _media_filetypes("Audio", AUDIO_FILE_EXTENSIONS)
        self._build_decode_only_tab(
            parent, media_type="audio", label="Audio", filetypes=filetypes
        )

    def _build_video_decode_only(self, parent: ttk.Frame) -> None:
        """Video decode tab."""
        filetypes = _media_filetypes("Video", VIDEO_FILE_EXTENSIONS)
        self._build_decode_only_tab(
            parent, media_type="video", label="Video", filetypes=filetypes
        )

    def _build_pdf_decode_only(self, parent: ttk.Frame) -> None:
        """PDF decode tab."""
        self._build_decode_only_tab(
            parent, media_type="pdf", label="PDF", filetypes=[("PDF", "*.pdf")]
        )

    def _build_decode_only_tab(
        self, parent: ttk.Frame, media_type: str, label: str, filetypes: list
    ) -> None:
        """Generic decode-only tab."""
        container = ttk.Frame(parent)
        container.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_MEDIUM, pady=PADDING_MEDIUM
        )

        decode = ttk.Labelframe(container, text=f"Decode {label}")
        decode.pack(fill=tk.X)

        stego_var = tk.StringVar(master=self.root)
        dec_pwd_var = tk.StringVar(master=self.root)
        dec_out_var = tk.StringVar(master=self.root)

        preview_func = None
        if media_type == "audio":
            preview_func = self._update_audio_preview
        elif media_type == "video":
            preview_func = self._update_video_preview
        elif media_type == "pdf":
            preview_func = self._update_pdf_preview

        self._file_row(
            decode,
            f"{label} file",
            stego_var,
            filetypes=filetypes,
            on_change=preview_func,
        )

        ttk.Separator(decode, orient=tk.HORIZONTAL).pack(
            fill=tk.X, padx=PADDING_MEDIUM, pady=PADDING_SMALL
        )

        ttk.Label(decode, text="Password (if needed)").pack(
            anchor=tk.W, padx=PADDING_MEDIUM
        )
        pwd_frame = PasswordEntry(decode, textvariable=dec_pwd_var)
        pwd_frame.pack(fill=tk.X, padx=PADDING_MEDIUM, pady=(0, PADDING_SMALL))

        self._save_row(
            decode,
            "Output file",
            dec_out_var,
            def_ext=".bin",
            filetypes=[("All Files", "*.*")],
        )

        ttk.Button(
            decode,
            text="Extract Data",
            style="Primary.TButton",
            width=BUTTON_WIDTH_LARGE,
            command=lambda: self._decode_media(
                media_type, stego_var.get(), dec_pwd_var.get(), dec_out_var.get()
            ),
        ).pack(
            anchor=tk.W, padx=PADDING_MEDIUM, pady=(PADDING_SMALL, PADDING_MEDIUM)
        )

    def _show_text_output(self, text: str) -> None:
        win = tk.Toplevel(self.root)
        win.title("Decoded Text")
        win.geometry("700x400")

        # Apply theme based on mode
        dialog_bg = _dialog_background(
            ttk.Style(self.root), dark_mode=self._detect_dark_mode()
        )
        win.configure(bg=dialog_bg)
        txt = tk.Text(win, wrap=tk.WORD, padx=12, pady=12, **theme.text_options())
        txt.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)
        txt.insert(tk.END, text)
        txt.config(state=tk.DISABLED)

        btn_row = ttk.Frame(win)
        btn_row.pack(fill=tk.X, padx=8, pady=(0, 8))
        ttk.Button(
            btn_row,
            text="Copy to Clipboard",
            command=lambda: self._copy_to_clipboard(text),
        ).pack(side=tk.LEFT)

    def _copy_to_clipboard(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
