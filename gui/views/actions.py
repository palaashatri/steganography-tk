"""Running encode and decode jobs."""

from __future__ import annotations

import subprocess
import threading
from pathlib import Path
from typing import Any, Callable, Optional
from tkinter import messagebox



from gui.commands import (
    build_secret_command,
    build_image_decode_command,
    payload_source_arguments,
    build_cli_command,
    build_metadata_encode_command,
    build_metadata_decode_command,
)
from gui.services import (
    build_image_encode_success_message,
)

try:
    from tkinterdnd2 import DND_FILES
except Exception:
    DND_FILES = None


class ActionsMixin:
    """Running encode and decode jobs."""

    def _run_command(
        self,
        cmd: list[str],
        action: str,
        on_success: Optional[Callable[[str], None]] = None,
        *,
        password: str | None = None,
        prng_key: str | None = None,
    ) -> None:
        command, credential_input = build_secret_command(
            cmd, password=password, prng_key=prng_key
        )

        def task():
            self.root.after(0, lambda: self._set_status(f"{action} in progress"))
            self.root.after(0, self.status.start)
            try:
                run_options: dict[str, Any] = {
                    "capture_output": True,
                    "text": True,
                    "timeout": 600,
                }
                if credential_input is not None:
                    run_options["input"] = credential_input
                result = subprocess.run(command, **run_options)
                stdout = result.stdout.strip()
                stderr = result.stderr.strip()
                if result.returncode == 0:
                    self.root.after(0, self.status.stop)
                    self.root.after(
                        0, lambda: self._set_status(f"{action} complete")
                    )
                    self.root.after(
                        0,
                        lambda: self._add_history(
                            action, "Success", stdout or "OK"
                        ),
                    )
                    if on_success:
                        self.root.after(0, lambda: on_success(stdout))
                else:
                    msg = stderr or stdout or "Operation failed"
                    self.root.after(0, self.status.stop)
                    self.root.after(0, lambda: self._set_status(f"{action} failed"))
                    self.root.after(
                        0, lambda: self._add_history(action, "Failed", msg[:200])
                    )
                    self.root.after(0, lambda: messagebox.showerror("Error", msg))
            except Exception as exc:
                self.root.after(0, self.status.stop)
                self.root.after(0, lambda: self._set_status(f"{action} error"))
                self.root.after(
                    0,
                    lambda e=exc: self._add_history(action, "Error", str(e)),
                )
                self.root.after(
                    0, lambda e=exc: messagebox.showerror("Error", str(e))
                )

        threading.Thread(target=task, daemon=True).start()

    def _encode_image(
        self,
        cover: str,
        message: str,
        payload_file: str,
        password: str,
        output: str,
        method: str,
        prng_key: str,
        compress: bool,
        comment: str,
        expires: str,
    ) -> None:
        if not cover:
            messagebox.showerror("Error", "Select a cover image.")
            return
        try:
            payload_arguments = payload_source_arguments(message, payload_file)
        except ValueError as exc:
            messagebox.showerror("Error", str(exc))
            return
        if not output:
            messagebox.showerror("Error", "Select an output file.")
            return
        if method in ("lsb-prng", "lsb-match-prng") and not prng_key:
            messagebox.showerror(
                "Error", "PRNG key is required for the selected method."
            )
            return
        if Path(output).suffix.lower() != ".png":
            messagebox.showerror(
                "Error", "Output file must be PNG for image encoding."
            )
            return

        cmd = build_cli_command(
            "encode",
            "--image",
            cover,
            "--out",
            output,
            "--method",
            method,
        )
        cmd.extend(payload_arguments)
        if compress:
            cmd.append("--compress")
        if comment:
            cmd.extend(["--comment", comment])
        if expires:
            cmd.extend(["--expires", expires])

        def on_success(_stdout: str) -> None:
            messagebox.showinfo(
                "Image encode complete",
                build_image_encode_success_message(output),
            )

        self._run_command(
            cmd,
            "Image encode",
            on_success,
            password=password,
            prng_key=prng_key,
        )

    def _decode_image(
        self, stego: str, password: str, output: str, method: str, prng_key: str
    ) -> None:
        if not stego:
            messagebox.showerror("Error", "Select a stego image.")
            return
        if not output.strip():
            messagebox.showerror(
                "Error", "Select an output file path for extracted data."
            )
            return
        if method in ("lsb-prng", "lsb-match-prng") and not prng_key:
            messagebox.showerror(
                "Error", "PRNG key is required for the selected method."
            )
            return

        cmd = build_image_decode_command(stego, output, method)

        def on_success(_stdout: str) -> None:
            messagebox.showinfo("Success", f"Decoded output saved to {output}")

        self._run_command(
            cmd,
            "Image decode",
            on_success,
            password=password,
            prng_key=prng_key,
        )

    def _encode_media(
        self,
        media_type: str,
        input_path: str,
        message: str,
        payload_file: str,
        password: str,
        output: str,
        compress: bool,
        comment: str,
        expires: str,
    ) -> None:
        if not input_path:
            messagebox.showerror("Error", f"Select a {media_type.upper()} file.")
            return
        try:
            payload_source_arguments(message, payload_file)
        except ValueError as exc:
            messagebox.showerror("Error", str(exc))
            return
        if not output:
            messagebox.showerror("Error", "Select an output file.")
            return

        cmd = build_metadata_encode_command(
            media_type,
            input_path,
            output,
            message=message,
            payload_file=payload_file or None,
            password=password or None,
            compress=compress,
            comment=comment or None,
            expires=expires or None,
        )
        self._run_command(cmd, f"{media_type.upper()} encode", password=password)

    def _decode_media(
        self,
        media_type: str,
        input_path: str,
        password: str,
        output: str,
    ) -> None:
        if not input_path:
            messagebox.showerror("Error", f"Select a {media_type.upper()} file.")
            return
        if not output:
            messagebox.showerror("Error", "Select an output file.")
            return

        cmd = build_metadata_decode_command(
            media_type, input_path, output, password=password or None
        )
        self._run_command(cmd, f"{media_type.upper()} decode", password=password)

    def _encode_pdf(
        self,
        pdf_path: str,
        message: str,
        payload_file: str,
        password: str,
        output: str,
        compress: bool,
        comment: str,
        expires: str,
    ) -> None:
        if not pdf_path:
            messagebox.showerror("Error", "Select a PDF file.")
            return
        try:
            payload_source_arguments(message, payload_file)
        except ValueError as exc:
            messagebox.showerror("Error", str(exc))
            return
        if not output:
            messagebox.showerror("Error", "Select an output PDF.")
            return

        cmd = build_metadata_encode_command(
            "pdf",
            pdf_path,
            output,
            message=message,
            payload_file=payload_file or None,
            password=password or None,
            compress=compress,
            comment=comment or None,
            expires=expires or None,
        )

        self._run_command(cmd, "PDF encode", password=password)

    def _decode_pdf(self, pdf_path: str, password: str, output: str) -> None:
        if not pdf_path:
            messagebox.showerror("Error", "Select a PDF file.")
            return
        if not output:
            messagebox.showerror("Error", "Select an output file.")
            return

        cmd = build_metadata_decode_command(
            "pdf", pdf_path, output, password=password or None
        )

        def on_success(_stdout: str) -> None:
            messagebox.showinfo("Success", f"Decoded output saved to {output}")

        self._run_command(cmd, "PDF decode", on_success, password=password)

    def _encode_video_frame(
        self,
        video_path: str,
        frame_index: int,
        message: str,
        payload_file: str,
        password: str,
        output: str,
        method: str,
        prng_key: str,
        compress: bool,
        comment: str,
        expires: str,
    ) -> None:
        if not video_path:
            messagebox.showerror("Error", "Select a video file.")
            return
        try:
            payload_arguments = payload_source_arguments(message, payload_file)
        except ValueError as exc:
            messagebox.showerror("Error", str(exc))
            return
        if not output:
            messagebox.showerror("Error", "Select an output video.")
            return
        if Path(output).suffix.lower() != ".mkv":
            messagebox.showerror(
                "Error", "Video-frame output must use lossless MKV format."
            )
            return
        if method in ("lsb-prng", "lsb-match-prng") and not prng_key:
            messagebox.showerror(
                "Error", "PRNG key is required for the selected method."
            )
            return

        cmd = build_cli_command(
            "video-frame-encode",
            "--video",
            video_path,
            "--out",
            output,
            "--frame",
            str(frame_index),
            "--method",
            method,
        )
        cmd.extend(payload_arguments)
        if compress:
            cmd.append("--compress")
        if comment:
            cmd.extend(["--comment", comment])
        if expires:
            cmd.extend(["--expires", expires])

        self._run_command(
            cmd, "Video frame encode", password=password, prng_key=prng_key
        )

    def _decode_video_frame(
        self,
        video_path: str,
        frame_index: int,
        password: str,
        output: str,
        method: str,
        prng_key: str,
    ) -> None:
        if not video_path:
            messagebox.showerror("Error", "Select a video file.")
            return
        if not output:
            messagebox.showerror("Error", "Select an output file.")
            return
        if method in ("lsb-prng", "lsb-match-prng") and not prng_key:
            messagebox.showerror(
                "Error", "PRNG key is required for the selected method."
            )
            return

        cmd = build_cli_command(
            "video-frame-decode",
            "--video",
            video_path,
            "--frame",
            str(frame_index),
            "--method",
            method,
            "--out",
            output,
        )

        def on_success(_stdout: str) -> None:
            messagebox.showinfo("Success", f"Decoded output saved to {output}")

        self._run_command(
            cmd,
            "Video frame decode",
            on_success,
            password=password,
            prng_key=prng_key,
        )
