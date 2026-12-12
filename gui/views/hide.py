"""Forms that embed data."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Callable

from gui.constants import (
    AUDIO_FILE_EXTENSIONS,
    VIDEO_FILE_EXTENSIONS,
    VIDEO_FRAME_FILE_EXTENSIONS,
)
from gui.services import (
    AsyncImageCapacityEstimator,
    ImageCapacityRequest,
    _media_filetypes,
    metadata_storage_notice,
)
from gui.widgets import (
    BUTTON_WIDTH_LARGE,
    PADDING_MEDIUM,
    PADDING_SMALL,
    PasswordEntry,
    PasswordValidator,
    PlaceholderEntry,
    Tooltip,
)

try:
    from tkinterdnd2 import DND_FILES
except Exception:
    DND_FILES = None


from gui.widgets import (
    CapacityBar,
    FormPage,
    MethodPicker,
    ResultPanel,
)


class HideMixin:
    """Forms that embed data."""

    def _build_hide_data_tab(self, parent: ttk.Frame) -> None:
        """Main 'Hide Data' tab with sub-tabs for different file types."""
        sub_notebook = ttk.Notebook(parent)
        sub_notebook.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_SMALL, pady=PADDING_SMALL
        )

        # Clear default tabs
        for tab_id in list(sub_notebook.tabs()):
            sub_notebook.forget(tab_id)

        image_frame = FormPage(sub_notebook)
        audio_frame = FormPage(sub_notebook)
        video_frame = FormPage(sub_notebook)
        pdf_frame = FormPage(sub_notebook)

        sub_notebook.add(image_frame, text="Images")
        sub_notebook.add(audio_frame, text="Audio")
        sub_notebook.add(video_frame, text="Video")
        sub_notebook.add(pdf_frame, text="PDF")

        self.hide_data_notebook = sub_notebook
        self.hide_data_carrier_tabs = {
            "image": image_frame,
            "audio": audio_frame,
            "video": video_frame,
            "pdf": pdf_frame,
        }
        self.hide_data_carrier_vars = {}

        self._build_image_tab(image_frame)
        self._build_audio_tab(audio_frame)
        self._build_video_tab(video_frame)
        self._build_pdf_tab(pdf_frame)

    def _build_advanced_tab(self, parent: ttk.Frame) -> None:
        """Advanced video-frame embedding features."""
        sub_notebook = ttk.Notebook(parent)
        sub_notebook.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_SMALL, pady=PADDING_SMALL
        )

        # Clear default tabs
        for tab_id in list(sub_notebook.tabs()):
            sub_notebook.forget(tab_id)

        hide_page = FormPage(sub_notebook)
        reveal_page = FormPage(sub_notebook)
        sub_notebook.add(hide_page, text="Hide in Video Frame")
        sub_notebook.add(reveal_page, text="Reveal from Video Frame")

        self._build_video_frames_tab(hide_page, reveal_page)

    def _build_image_tab(self, page: FormPage) -> None:
        container = ttk.Frame(page.interior)
        container.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_MEDIUM, pady=PADDING_MEDIUM
        )

        encode = ttk.Labelframe(container, text="Encode Image")
        encode.pack(fill=tk.X, pady=(0, PADDING_MEDIUM))

        cover_var = tk.StringVar(master=self.root)
        self.hide_data_carrier_vars["image"] = cover_var
        msg_var = tk.StringVar(master=self.root)
        payload_file_var = tk.StringVar(master=self.root)
        pwd_var = tk.StringVar(master=self.root)
        out_var = tk.StringVar(master=self.root)
        method_var = tk.StringVar(master=self.root, value="auto")
        prng_var = tk.StringVar(master=self.root)
        compress_var = tk.BooleanVar(master=self.root, value=False)
        comment_var = tk.StringVar(master=self.root)
        expires_var = tk.StringVar(master=self.root)
        capacity_var = tk.StringVar(master=self.root, value="Capacity: ")
        strength_var = tk.StringVar(master=self.root, value="Strength: ")

        self.image_vars = {
            "method": method_var,
            "prng_key": prng_var,
            "compress": compress_var,
        }

        self._file_row(
            encode,
            "Cover image",
            cover_var,
            filetypes=[("Images", "*.png *.jpg *.jpeg")],
            on_change=self._update_image_preview,
        )
        capacity_bar = CapacityBar(encode, capacity_var)
        capacity_bar.pack(fill=tk.X, padx=PADDING_MEDIUM, pady=(0, PADDING_SMALL))

        ttk.Separator(encode, orient=tk.HORIZONTAL).pack(
            fill=tk.X, padx=PADDING_MEDIUM, pady=PADDING_SMALL
        )

        ttk.Label(encode, text="Message").pack(anchor=tk.W, padx=PADDING_MEDIUM)
        msg_entry = PlaceholderEntry(
            encode, textvariable=msg_var, placeholder="Enter secret message..."
        )
        msg_entry.pack(fill=tk.X, padx=PADDING_MEDIUM, pady=(0, PADDING_SMALL))
        paste_btn = ttk.Button(
            encode,
            text="Paste from Clipboard",
            command=lambda: msg_var.set(self._paste_clipboard()),
        )
        paste_btn.pack(anchor=tk.W, padx=PADDING_MEDIUM, pady=(0, PADDING_SMALL))
        Tooltip(paste_btn, "Paste text from the system clipboard")

        self._file_row(
            encode,
            "Payload file (optional)",
            payload_file_var,
            filetypes=[("All Files", "*.*")],
        )

        ttk.Separator(encode, orient=tk.HORIZONTAL).pack(
            fill=tk.X, padx=PADDING_MEDIUM, pady=PADDING_SMALL
        )

        ttk.Label(encode, text="Password (optional)").pack(
            anchor=tk.W, padx=PADDING_MEDIUM
        )
        pwd_entry_frame = PasswordEntry(encode, textvariable=pwd_var)
        pwd_entry_frame.pack(fill=tk.X, padx=PADDING_MEDIUM, pady=(0, 4))
        ttk.Label(
            encode,
            textvariable=strength_var,
            font=("TkDefaultFont", 8),
            foreground="#666",
        ).pack(anchor=tk.W, padx=PADDING_MEDIUM, pady=(0, PADDING_SMALL))

        MethodPicker(encode, method_var, prng_var).pack(
            fill=tk.X, padx=PADDING_MEDIUM, pady=(0, PADDING_SMALL)
        )

        ttk.Separator(encode, orient=tk.HORIZONTAL).pack(
            fill=tk.X, padx=PADDING_MEDIUM, pady=PADDING_SMALL
        )

        options_row = ttk.Frame(encode)
        options_row.pack(fill=tk.X, padx=PADDING_MEDIUM, pady=(0, PADDING_SMALL))
        ttk.Checkbutton(
            options_row, text="Compress payload", variable=compress_var
        ).pack(side=tk.LEFT)

        ttk.Label(encode, text="Comment (optional)").pack(
            anchor=tk.W, padx=PADDING_MEDIUM
        )
        PlaceholderEntry(
            encode, textvariable=comment_var, placeholder="Optional comment"
        ).pack(fill=tk.X, padx=PADDING_MEDIUM, pady=(0, PADDING_SMALL))
        ttk.Label(encode, text="Expires (YYYY-MM-DD or ISO datetime)").pack(
            anchor=tk.W, padx=PADDING_MEDIUM
        )
        PlaceholderEntry(
            encode, textvariable=expires_var, placeholder="e.g., 2026-12-31"
        ).pack(fill=tk.X, padx=PADDING_MEDIUM, pady=(0, PADDING_SMALL))

        self._save_row(
            page.footer,
            "Output file",
            out_var,
            def_ext=".png",
            filetypes=[("PNG", "*.png")],
        )

        self._action_button(
            page.footer,
            text="Embed Data",
            style="Primary.TButton",
            width=BUTTON_WIDTH_LARGE,
            command=lambda: self._encode_image(
                cover_var.get(),
                msg_var.get(),
                payload_file_var.get(),
                pwd_var.get(),
                out_var.get(),
                method_var.get(),
                prng_var.get(),
                compress_var.get(),
                comment_var.get(),
                expires_var.get(),
            ),
        ).pack(
            anchor=tk.W, padx=PADDING_MEDIUM, pady=(PADDING_SMALL, PADDING_MEDIUM)
        )

        def publish_capacity(message: str) -> None:
            capacity_var.set(message)
            capacity_bar.show(
                getattr(message, "ratio", None), getattr(message, "fits", True)
            )

        capacity_estimator = AsyncImageCapacityEstimator(self.root, publish_capacity)

        def update_capacity(*_):
            cover_path = cover_var.get()
            if not cover_path:
                capacity_estimator.invalidate()
                publish_capacity("Estimated envelope: select a cover image")
                return
            snapshot = ImageCapacityRequest(
                cover_path=cover_path,
                payload_file_path=payload_file_var.get(),
                message=msg_var.get(),
                password=pwd_var.get() or None,
                compress=bool(compress_var.get()),
                comment=comment_var.get() or None,
                expires=expires_var.get() or None,
                method=method_var.get(),
            )
            capacity_var.set("Estimating encoded envelope...")
            capacity_estimator.request(snapshot)

        def update_strength(*_):
            _, label = PasswordValidator.check_strength(pwd_var.get())
            strength_var.set(f"Strength: {label}")

        for variable in (
            cover_var,
            msg_var,
            payload_file_var,
            pwd_var,
            compress_var,
            comment_var,
            expires_var,
            method_var,
        ):
            variable.trace_add("write", update_capacity)
        pwd_var.trace_add("write", update_strength)
        update_capacity()

    def _build_audio_tab(self, page: FormPage) -> None:
        filetypes = _media_filetypes("Audio", AUDIO_FILE_EXTENSIONS)
        self._build_media_tab(
            page,
            media_type="audio",
            label="Audio",
            filetypes=filetypes,
            def_ext=".mp3",
            preview_func=self._update_audio_preview,
        )

    def _build_video_tab(self, page: FormPage) -> None:
        filetypes = _media_filetypes("Video", VIDEO_FILE_EXTENSIONS)
        self._build_media_tab(
            page,
            media_type="video",
            label="Video",
            filetypes=filetypes,
            def_ext=".mp4",
            preview_func=self._update_video_preview,
        )

    def _build_video_frames_tab(self, page: FormPage, reveal_page: FormPage) -> None:
        container = ttk.Frame(page.interior)
        container.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        encode = ttk.Labelframe(container, text="Encode Video Frame")
        encode.pack(fill=tk.X, pady=(0, 12))

        video_var = tk.StringVar(master=self.root)
        frame_var = tk.IntVar(master=self.root, value=0)
        msg_var = tk.StringVar(master=self.root)
        payload_file_var = tk.StringVar(master=self.root)
        pwd_var = tk.StringVar(master=self.root)
        out_var = tk.StringVar(master=self.root)
        method_var = tk.StringVar(master=self.root, value="auto")
        prng_var = tk.StringVar(master=self.root)
        compress_var = tk.BooleanVar(master=self.root, value=False)
        comment_var = tk.StringVar(master=self.root)
        expires_var = tk.StringVar(master=self.root)

        video_filetypes = _media_filetypes("Video", VIDEO_FRAME_FILE_EXTENSIONS)
        self._file_row(
            encode,
            "Video file",
            video_var,
            filetypes=video_filetypes,
            on_change=self._update_video_preview,
        )
        frame_row = ttk.Frame(encode)
        frame_row.pack(fill=tk.X, padx=10, pady=(0, 8))
        ttk.Label(frame_row, text="Frame index").pack(side=tk.LEFT)
        ttk.Spinbox(
            frame_row, from_=0, to=1_000_000, textvariable=frame_var, width=8
        ).pack(side=tk.LEFT, padx=8)

        ttk.Label(encode, text="Message").pack(anchor=tk.W, padx=10)
        ttk.Entry(encode, textvariable=msg_var).pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )
        self._file_row(
            encode,
            "Payload file (optional)",
            payload_file_var,
            filetypes=[("All Files", "*.*")],
        )

        ttk.Label(encode, text="Password (optional)").pack(anchor=tk.W, padx=10)
        ttk.Entry(encode, textvariable=pwd_var, show="*").pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )

        MethodPicker(encode, method_var, prng_var).pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )

        ttk.Checkbutton(
            encode, text="Compress payload", variable=compress_var
        ).pack(anchor=tk.W, padx=10, pady=(0, 8))
        ttk.Label(encode, text="Comment (optional)").pack(anchor=tk.W, padx=10)
        ttk.Entry(encode, textvariable=comment_var).pack(
            fill=tk.X, padx=10, pady=(0, 6)
        )
        ttk.Label(encode, text="Expires (YYYY-MM-DD or ISO datetime)").pack(
            anchor=tk.W, padx=10
        )
        ttk.Entry(encode, textvariable=expires_var).pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )

        self._save_row(
            page.footer,
            "Output video (lossless MKV)",
            out_var,
            def_ext=".mkv",
            filetypes=[("Matroska video", "*.mkv")],
        )

        self._action_button(
            page.footer,
            text="Embed in Frame",
            command=lambda: self._encode_video_frame(
                video_var.get(),
                frame_var.get(),
                msg_var.get(),
                payload_file_var.get(),
                pwd_var.get(),
                out_var.get(),
                method_var.get(),
                prng_var.get(),
                compress_var.get(),
                comment_var.get(),
                expires_var.get(),
            ),
        ).pack(anchor=tk.W, padx=10, pady=(0, 10))

        dec_container = ttk.Frame(reveal_page.interior)
        dec_container.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        decode = ttk.Labelframe(dec_container, text="Decode Video Frame")
        decode.pack(fill=tk.X)

        dec_video = tk.StringVar(master=self.root)
        dec_frame = tk.IntVar(master=self.root, value=0)
        dec_pwd = tk.StringVar(master=self.root)
        dec_out = tk.StringVar(master=self.root)
        dec_method = tk.StringVar(master=self.root, value="auto")
        dec_prng = tk.StringVar(master=self.root)

        self._file_row(
            decode,
            "Video file",
            dec_video,
            filetypes=video_filetypes,
            on_change=self._update_video_preview,
        )
        dec_row = ttk.Frame(decode)
        dec_row.pack(fill=tk.X, padx=10, pady=(0, 8))
        ttk.Label(dec_row, text="Frame index").pack(side=tk.LEFT)
        ttk.Spinbox(
            dec_row, from_=0, to=1_000_000, textvariable=dec_frame, width=8
        ).pack(side=tk.LEFT, padx=8)
        MethodPicker(decode, dec_method, dec_prng).pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )

        ttk.Label(decode, text="Password (if needed)").pack(anchor=tk.W, padx=10)
        ttk.Entry(decode, textvariable=dec_pwd, show="*").pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )
        panel = ResultPanel(dec_container)
        panel.pack(fill=tk.BOTH, expand=True, pady=(8, 0))
        self._save_row(
            reveal_page.footer,
            "Save to (optional)",
            dec_out,
            def_ext=".bin",
            filetypes=[("All Files", "*.*")],
        )
        self._action_button(
            reveal_page.footer,
            text="Extract from Frame",
            style="Primary.TButton",
            command=lambda: self._decode_video_frame(
                dec_video.get(),
                dec_frame.get(),
                dec_pwd.get(),
                dec_out.get(),
                dec_method.get(),
                dec_prng.get(),
                panel,
            ),
        ).pack(anchor=tk.W, padx=10, pady=(0, 8))

    def _pack_metadata_storage_notice(
        self, parent: ttk.Frame, media_type: str
    ) -> None:
        label = ttk.Label(
            parent,
            text=metadata_storage_notice(media_type),
            justify=tk.LEFT,
        )
        label.pack(anchor=tk.W, fill=tk.X, padx=10, pady=(8, 0))
        label.bind(
            "<Configure>",
            lambda event: event.widget.configure(
                wraplength=max(1, event.width)
            ),
            add="+",
        )

    def _build_pdf_tab(self, page: FormPage) -> None:
        container = ttk.Frame(page.interior)
        container.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        encode = ttk.Labelframe(container, text="Encode PDF")
        encode.pack(fill=tk.X, pady=(0, 12))

        pdf_var = tk.StringVar(master=self.root)
        self.hide_data_carrier_vars["pdf"] = pdf_var
        msg_var = tk.StringVar(master=self.root)
        payload_file_var = tk.StringVar(master=self.root)
        pwd_var = tk.StringVar(master=self.root)
        out_var = tk.StringVar(master=self.root)
        compress_var = tk.BooleanVar(master=self.root, value=False)
        comment_var = tk.StringVar(master=self.root)
        expires_var = tk.StringVar(master=self.root)

        self._file_row(
            encode,
            "PDF file",
            pdf_var,
            filetypes=[("PDF", "*.pdf")],
            on_change=self._update_pdf_preview,
        )
        self._pack_metadata_storage_notice(encode, "PDF")
        ttk.Label(encode, text="Message").pack(anchor=tk.W, padx=10)
        ttk.Entry(encode, textvariable=msg_var).pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )
        self._file_row(
            encode,
            "Payload file (optional)",
            payload_file_var,
            filetypes=[("All Files", "*.*")],
        )
        ttk.Label(encode, text="Password (optional)").pack(anchor=tk.W, padx=10)
        ttk.Entry(encode, textvariable=pwd_var, show="*").pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )
        ttk.Checkbutton(
            encode, text="Compress payload", variable=compress_var
        ).pack(anchor=tk.W, padx=10, pady=(0, 8))
        ttk.Label(encode, text="Comment (optional)").pack(anchor=tk.W, padx=10)
        ttk.Entry(encode, textvariable=comment_var).pack(
            fill=tk.X, padx=10, pady=(0, 6)
        )
        ttk.Label(encode, text="Expires (YYYY-MM-DD or ISO datetime)").pack(
            anchor=tk.W, padx=10
        )
        ttk.Entry(encode, textvariable=expires_var).pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )
        self._save_row(
            page.footer,
            "Output PDF",
            out_var,
            def_ext=".pdf",
            filetypes=[("PDF", "*.pdf")],
        )

        self._action_button(
            page.footer,
            text="Embed in PDF",
            style="Primary.TButton",
            command=lambda: self._encode_pdf(
                pdf_var.get(),
                msg_var.get(),
                payload_file_var.get(),
                pwd_var.get(),
                out_var.get(),
                compress_var.get(),
                comment_var.get(),
                expires_var.get(),
            ),
        ).pack(anchor=tk.W, padx=10, pady=(0, 10))

    def _build_media_tab(
        self,
        page: FormPage,
        media_type: str,
        label: str,
        filetypes: list[tuple[str, str]],
        def_ext: str,
        preview_func: Callable[[str], None] | None = None,
    ) -> None:
        container = ttk.Frame(page.interior)
        container.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        encode = ttk.Labelframe(container, text=f"Encode {label}")
        encode.pack(fill=tk.X, pady=(0, 12))

        input_var = tk.StringVar(master=self.root)
        if media_type in {"audio", "video"}:
            self.hide_data_carrier_vars[media_type] = input_var
        msg_var = tk.StringVar(master=self.root)
        payload_file_var = tk.StringVar(master=self.root)
        pwd_var = tk.StringVar(master=self.root)
        out_var = tk.StringVar(master=self.root)
        compress_var = tk.BooleanVar(master=self.root, value=False)
        comment_var = tk.StringVar(master=self.root)
        expires_var = tk.StringVar(master=self.root)

        self._file_row(
            encode,
            f"{label} file",
            input_var,
            filetypes=filetypes,
            on_change=preview_func,
        )
        self._pack_metadata_storage_notice(encode, label)
        ttk.Label(encode, text="Message").pack(anchor=tk.W, padx=10)
        ttk.Entry(encode, textvariable=msg_var).pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )
        self._file_row(
            encode,
            "Payload file (optional)",
            payload_file_var,
            filetypes=[("All Files", "*.*")],
        )
        ttk.Label(encode, text="Password (optional)").pack(anchor=tk.W, padx=10)
        ttk.Entry(encode, textvariable=pwd_var, show="*").pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )
        ttk.Checkbutton(
            encode, text="Compress payload", variable=compress_var
        ).pack(anchor=tk.W, padx=10, pady=(0, 8))
        ttk.Label(encode, text="Comment (optional)").pack(anchor=tk.W, padx=10)
        ttk.Entry(encode, textvariable=comment_var).pack(
            fill=tk.X, padx=10, pady=(0, 6)
        )
        ttk.Label(encode, text="Expires (YYYY-MM-DD or ISO datetime)").pack(
            anchor=tk.W, padx=10
        )
        ttk.Entry(encode, textvariable=expires_var).pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )
        self._save_row(
            page.footer, "Output file", out_var, def_ext=def_ext, filetypes=filetypes
        )

        self._action_button(
            page.footer,
            text="Embed Data",
            style="Primary.TButton",
            command=lambda: self._encode_media(
                media_type,
                input_var.get(),
                msg_var.get(),
                payload_file_var.get(),
                pwd_var.get(),
                out_var.get(),
                compress_var.get(),
                comment_var.get(),
                expires_var.get(),
            ),
        ).pack(anchor=tk.W, padx=10, pady=(0, 10))
