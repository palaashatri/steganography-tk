"""Running encode and decode jobs."""

from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any, Callable, Optional

from gui.commands import (
    build_cli_command,
    build_image_decode_command,
    build_metadata_decode_command,
    build_metadata_encode_command,
    build_secret_command,
    payload_source_arguments,
)
from gui.services import (
    build_image_encode_success_message,
)

try:
    from tkinterdnd2 import DND_FILES
except Exception:
    DND_FILES = None

import shutil
import tempfile

from gui.jobs import Job, JobCancelled
from gui.widgets import (
    KEYED_METHODS,
    ResultPanel,
    method_arguments,
)


class ActionsMixin:
    """Running encode and decode jobs."""

    def _action_button(self, parent: tk.Misc, **options: Any) -> ttk.Button:
        """A button that is disabled while any job is running."""
        button = ttk.Button(parent, **options)
        self.action_buttons.append(button)
        if self._job is not None:
            button.state(["disabled"])
        return button

    def _start_job(self, action: str) -> Job | None:
        if self._job is not None:
            messagebox.showinfo(
                "Busy", "Wait for the current operation to finish, or cancel it."
            )
            return None
        job = self._job = Job()
        for button in self.action_buttons:
            button.state(["disabled"])
        self._set_status(f"{action} in progress")
        self.status.start(job.cancel)
        return job

    def _finish_job(self) -> None:
        self._job = None
        for button in self.action_buttons:
            button.state(["!disabled"])
        self.status.stop()

    def _report_cancel(self, action: str) -> None:
        self._set_status(f"{action} cancelled")
        self._add_history(action, "Cancelled", "Stopped by user")

    def _run_command(
        self,
        cmd: list[str],
        action: str,
        on_success: Optional[Callable[[str], None]] = None,
        *,
        password: str | None = None,
        prng_key: str | None = None,
        output: str | None = None,
        cleanup: Callable[[], None] | None = None,
    ) -> None:
        command, credential_input = build_secret_command(
            cmd, password=password, prng_key=prng_key
        )
        job = self._start_job(action)
        if job is None:
            if cleanup:
                cleanup()
            return
        # A cancelled run must not leave a partial file it created.
        remove_on_cancel = (
            Path(output) if output and not Path(output).exists() else None
        )

        def done(result: Any, error: Exception | None) -> None:
            self._finish_job()
            try:
                if isinstance(error, JobCancelled):
                    if remove_on_cancel is not None:
                        remove_on_cancel.unlink(missing_ok=True)
                    self._report_cancel(action)
                elif error is not None:
                    self._set_status(f"{action} error")
                    self._add_history(action, "Error", str(error))
                    messagebox.showerror("Error", str(error))
                elif result.returncode != 0:
                    message = (
                        result.stderr.strip()
                        or result.stdout.strip()
                        or "Operation failed"
                    )
                    self._set_status(f"{action} failed")
                    self._add_history(action, "Failed", message[-200:])
                    messagebox.showerror("Error", message)
                else:
                    stdout = result.stdout.strip()
                    self._set_status(f"{action} complete")
                    self._add_history(action, "Success", stdout or "OK")
                    if on_success:
                        on_success(stdout)
            finally:
                if cleanup:
                    cleanup()

        self._background(lambda: job.run(command, input=credential_input), done)

    def _reveal(
        self,
        build: Callable[[str], list[str]],
        action: str,
        output: str,
        panel: ResultPanel,
        *,
        password: str | None = None,
        prng_key: str | None = None,
    ) -> None:
        """Decode to ``output``, or show the result in ``panel`` when it is blank."""
        if self._job is not None:
            self._start_job(action)
            return
        panel.clear()
        scratch = Path(tempfile.mkdtemp(prefix="stego-reveal-"))
        output = output.strip()
        target = output or str(scratch / "payload")
        details_path = scratch / "metadata.json"
        command = [*build(target), "--metadata-out", str(details_path)]

        def on_success(_stdout: str) -> None:
            details = json.loads(details_path.read_text(encoding="utf-8"))
            name = details.get("filename")
            if output:
                note = f"\nOriginal file name: {name}" if name else ""
                messagebox.showinfo(
                    "Success", f"Decoded output saved to {output}{note}"
                )
            else:
                panel.show(
                    Path(target).read_bytes(), name, details.get("comment", "")
                )

        self._run_command(
            command,
            action,
            on_success,
            password=password,
            prng_key=prng_key,
            output=output or None,
            cleanup=lambda: shutil.rmtree(scratch, ignore_errors=True),
        )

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
        if method in KEYED_METHODS and not prng_key:
            messagebox.showerror(
                "Error", "PRNG key is required for the selected method."
            )
            return
        if method == "lsb-secure" and not password:
            messagebox.showerror("Error", "Password-scattered needs a password.")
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
            *method_arguments(method),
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
            output=output,
        )

    def _decode_image(
        self,
        stego: str,
        password: str,
        output: str,
        method: str,
        prng_key: str,
        panel: ResultPanel,
    ) -> None:
        if not stego:
            messagebox.showerror("Error", "Select a stego image.")
            return
        if method in KEYED_METHODS and not prng_key:
            messagebox.showerror("Error", "A key is required for the selected method.")
            return
        self._reveal(
            lambda target: build_image_decode_command(stego, target, method),
            "Image decode",
            output,
            panel,
            password=password,
            prng_key=prng_key if method in KEYED_METHODS else None,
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
        self._run_command(
            cmd, f"{media_type.upper()} encode", password=password, output=output
        )

    def _decode_media(
        self,
        media_type: str,
        input_path: str,
        password: str,
        output: str,
        panel: ResultPanel,
    ) -> None:
        if not input_path:
            messagebox.showerror("Error", f"Select a {media_type.upper()} file.")
            return
        self._reveal(
            lambda target: build_metadata_decode_command(
                media_type, input_path, target, password=password or None
            ),
            f"{media_type.upper()} decode",
            output,
            panel,
            password=password,
        )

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

        self._run_command(cmd, "PDF encode", password=password, output=output)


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
        if method == "lsb-secure" and not password:
            messagebox.showerror("Error", "Password-scattered needs a password.")
            return
        if method in KEYED_METHODS and not prng_key:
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
            *method_arguments(method),
        )
        cmd.extend(payload_arguments)
        if compress:
            cmd.append("--compress")
        if comment:
            cmd.extend(["--comment", comment])
        if expires:
            cmd.extend(["--expires", expires])

        self._run_command(
            cmd,
            "Video frame encode",
            password=password,
            prng_key=prng_key,
            output=output,
        )

    def _decode_video_frame(
        self,
        video_path: str,
        frame_index: int,
        password: str,
        output: str,
        method: str,
        prng_key: str,
        panel: ResultPanel,
    ) -> None:
        if not video_path:
            messagebox.showerror("Error", "Select a video file.")
            return
        if method in KEYED_METHODS and not prng_key:
            messagebox.showerror("Error", "A key is required for the selected method.")
            return
        self._reveal(
            lambda target: build_cli_command(
                "video-frame-decode",
                "--video",
                video_path,
                "--frame",
                str(frame_index),
                *method_arguments(method),
                "--out",
                target,
            ),
            "Video frame decode",
            output,
            panel,
            password=password,
            prng_key=prng_key if method in KEYED_METHODS else None,
        )
