"""Batch image operations."""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk



from gui.commands import (
    build_secret_command,
    build_cli_command,
    plan_batch_output_paths,
    run_batch_commands,
)

try:
    from tkinterdnd2 import DND_FILES
except Exception:
    DND_FILES = None


class BatchMixin:
    """Batch image operations."""

    def _build_batch_tab(self, parent: ttk.Frame) -> None:
        container = ttk.Frame(parent)
        container.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        batch_encode = ttk.Labelframe(container, text="Batch Encode Images")
        batch_encode.pack(fill=tk.BOTH, expand=True, pady=(0, 12))

        files_var = []
        listbox = tk.Listbox(batch_encode, height=6)
        listbox.pack(fill=tk.X, padx=10, pady=6)

        def add_files():
            paths = filedialog.askopenfilenames(
                filetypes=[("Images", "*.png *.jpg *.jpeg *.gif")]
            )
            for p in paths:
                if p not in files_var:
                    files_var.append(p)
                    listbox.insert(tk.END, p)

        def remove_selected():
            sel = listbox.curselection()
            for idx in reversed(sel):
                files_var.pop(idx)
                listbox.delete(idx)

        btn_row = ttk.Frame(batch_encode)
        btn_row.pack(fill=tk.X, padx=10, pady=(0, 6))
        ttk.Button(btn_row, text="Add Files", command=add_files).pack(side=tk.LEFT)
        ttk.Button(btn_row, text="Remove Selected", command=remove_selected).pack(
            side=tk.LEFT, padx=6
        )

        msg_var = tk.StringVar(master=self.root)
        pwd_var = tk.StringVar(master=self.root)
        out_dir_var = tk.StringVar(master=self.root)
        method_var = tk.StringVar(master=self.root, value="lsb")
        prng_var = tk.StringVar(master=self.root)
        compress_var = tk.BooleanVar(master=self.root, value=False)

        ttk.Label(batch_encode, text="Message").pack(anchor=tk.W, padx=10)
        ttk.Entry(batch_encode, textvariable=msg_var).pack(
            fill=tk.X, padx=10, pady=(0, 6)
        )
        ttk.Label(batch_encode, text="Password (optional)").pack(
            anchor=tk.W, padx=10
        )
        ttk.Entry(batch_encode, textvariable=pwd_var, show="*").pack(
            fill=tk.X, padx=10, pady=(0, 6)
        )

        method_row = ttk.Frame(batch_encode)
        method_row.pack(fill=tk.X, padx=10, pady=(0, 6))
        ttk.Label(method_row, text="Method").pack(side=tk.LEFT)
        ttk.Combobox(
            method_row,
            textvariable=method_var,
            state="readonly",
            values=["lsb", "lsb-prng", "lsb-match-prng"],
            width=18,
        ).pack(side=tk.LEFT, padx=8)
        ttk.Label(method_row, text="PRNG key").pack(side=tk.LEFT, padx=(16, 0))
        ttk.Entry(method_row, textvariable=prng_var, width=28).pack(
            side=tk.LEFT, padx=8
        )

        ttk.Checkbutton(
            batch_encode, text="Compress payload", variable=compress_var
        ).pack(anchor=tk.W, padx=10)

        out_row = ttk.Frame(batch_encode)
        out_row.pack(fill=tk.X, padx=10, pady=(6, 8))
        ttk.Label(out_row, text="Output folder").pack(side=tk.LEFT)
        ttk.Entry(out_row, textvariable=out_dir_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=8
        )
        ttk.Button(
            out_row,
            text="Browse",
            command=lambda: out_dir_var.set(filedialog.askdirectory()),
        ).pack(side=tk.LEFT)

        ttk.Button(
            batch_encode,
            text="Run Batch Encode",
            command=lambda: self._batch_encode_images(
                files_var,
                msg_var.get(),
                pwd_var.get(),
                out_dir_var.get(),
                method_var.get(),
                prng_var.get(),
                compress_var.get(),
            ),
        ).pack(anchor=tk.W, padx=10, pady=(0, 10))

        batch_decode = ttk.Labelframe(container, text="Batch Decode Images")
        batch_decode.pack(fill=tk.BOTH, expand=True)

        dec_files = []
        dec_list = tk.Listbox(batch_decode, height=6)
        dec_list.pack(fill=tk.X, padx=10, pady=6)

        def add_dec_files():
            paths = filedialog.askopenfilenames(
                filetypes=[("Images", "*.png *.jpg *.jpeg *.gif")]
            )
            for p in paths:
                if p not in dec_files:
                    dec_files.append(p)
                    dec_list.insert(tk.END, p)

        def remove_dec_selected():
            sel = dec_list.curselection()
            for idx in reversed(sel):
                dec_files.pop(idx)
                dec_list.delete(idx)

        dec_btn_row = ttk.Frame(batch_decode)
        dec_btn_row.pack(fill=tk.X, padx=10, pady=(0, 6))
        ttk.Button(dec_btn_row, text="Add Files", command=add_dec_files).pack(
            side=tk.LEFT
        )
        ttk.Button(
            dec_btn_row, text="Remove Selected", command=remove_dec_selected
        ).pack(side=tk.LEFT, padx=6)

        dec_pwd_var = tk.StringVar(master=self.root)
        dec_out_dir = tk.StringVar(master=self.root)
        dec_method = tk.StringVar(master=self.root, value="lsb")
        dec_prng = tk.StringVar(master=self.root)

        ttk.Label(batch_decode, text="Password (optional)").pack(
            anchor=tk.W, padx=10
        )
        ttk.Entry(batch_decode, textvariable=dec_pwd_var, show="*").pack(
            fill=tk.X, padx=10, pady=(0, 6)
        )

        dec_method_row = ttk.Frame(batch_decode)
        dec_method_row.pack(fill=tk.X, padx=10, pady=(0, 6))
        ttk.Label(dec_method_row, text="Method").pack(side=tk.LEFT)
        ttk.Combobox(
            dec_method_row,
            textvariable=dec_method,
            state="readonly",
            values=["lsb", "lsb-prng", "lsb-match-prng"],
            width=18,
        ).pack(side=tk.LEFT, padx=8)
        ttk.Label(dec_method_row, text="PRNG key").pack(side=tk.LEFT, padx=(16, 0))
        ttk.Entry(dec_method_row, textvariable=dec_prng, width=28).pack(
            side=tk.LEFT, padx=8
        )

        out_dec_row = ttk.Frame(batch_decode)
        out_dec_row.pack(fill=tk.X, padx=10, pady=(6, 8))
        ttk.Label(out_dec_row, text="Output folder").pack(side=tk.LEFT)
        ttk.Entry(out_dec_row, textvariable=dec_out_dir).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=8
        )
        ttk.Button(
            out_dec_row,
            text="Browse",
            command=lambda: dec_out_dir.set(filedialog.askdirectory()),
        ).pack(side=tk.LEFT)

        ttk.Button(
            batch_decode,
            text="Run Batch Decode",
            command=lambda: self._batch_decode_images(
                dec_files,
                dec_pwd_var.get(),
                dec_out_dir.get(),
                dec_method.get(),
                dec_prng.get(),
            ),
        ).pack(anchor=tk.W, padx=10, pady=(0, 10))

    def _batch_encode_images(
        self,
        files: list[str],
        message: str,
        password: str,
        output_dir: str,
        method: str,
        prng_key: str,
        compress: bool,
    ) -> None:
        if not files:
            messagebox.showerror("Error", "Add at least one image file.")
            return
        if not message:
            messagebox.showerror("Error", "Enter a message to embed.")
            return
        if not output_dir:
            messagebox.showerror("Error", "Select an output folder.")
            return
        if method in ("lsb-prng", "lsb-match-prng") and not prng_key:
            messagebox.showerror(
                "Error", "PRNG key is required for the selected method."
            )
            return

        source_files = list(files)
        try:
            destinations = plan_batch_output_paths(
                source_files, output_dir, "encode"
            )
        except (FileExistsError, NotADirectoryError, ValueError) as exc:
            messagebox.showerror("Error", str(exc))
            return

        commands = []
        credential_inputs = []
        for source, destination in zip(source_files, destinations):
            command = build_cli_command(
                "encode",
                "--image",
                source,
                "--out",
                str(destination),
                "--message",
                message,
                "--method",
                method,
            )
            if compress:
                command.append("--compress")
            command, credential_input = build_secret_command(
                command, password=password, prng_key=prng_key
            )
            commands.append(command)
            credential_inputs.append(credential_input)

        def on_progress(index: int, total: int) -> None:
            self.root.after(
                0,
                lambda i=index, count=total: self._set_status(
                    f"Batch encode {i}/{count}"
                ),
            )

        def on_finished(error: Exception | None) -> None:
            self.root.after(0, self.status.stop)
            if error is None:
                self.root.after(
                    0, lambda: self._set_status("Batch encode complete")
                )
                self.root.after(
                    0,
                    lambda: self._add_history(
                        "Batch encode", "Success", f"{len(source_files)} files"
                    ),
                )
                return
            error_message = str(error)
            self.root.after(0, lambda: self._set_status("Batch encode failed"))
            self.root.after(
                0,
                lambda e=error_message: self._add_history(
                    "Batch encode", "Failed", e[:200]
                ),
            )
            self.root.after(
                0,
                lambda e=error_message: messagebox.showerror("Error", e),
            )

        def task():
            self.root.after(0, self.status.start)
            self.root.after(0, lambda: self._set_status("Batch encode in progress"))
            run_batch_commands(
                commands,
                credential_inputs=credential_inputs,
                on_progress=on_progress,
                on_finished=on_finished,
                destinations=destinations,
            )

        threading.Thread(target=task, daemon=True).start()

    def _batch_decode_images(
        self,
        files: list[str],
        password: str,
        output_dir: str,
        method: str,
        prng_key: str,
    ) -> None:
        if not files:
            messagebox.showerror("Error", "Add at least one image file.")
            return
        if not output_dir:
            messagebox.showerror("Error", "Select an output folder.")
            return
        if method in ("lsb-prng", "lsb-match-prng") and not prng_key:
            messagebox.showerror(
                "Error", "PRNG key is required for the selected method."
            )
            return

        source_files = list(files)
        try:
            destinations = plan_batch_output_paths(
                source_files, output_dir, "decode"
            )
        except (FileExistsError, NotADirectoryError, ValueError) as exc:
            messagebox.showerror("Error", str(exc))
            return

        commands = []
        credential_inputs = []
        for source, destination in zip(source_files, destinations):
            command = build_cli_command(
                "decode",
                "--image",
                source,
                "--out",
                str(destination),
                "--method",
                method,
            )
            command, credential_input = build_secret_command(
                command, password=password, prng_key=prng_key
            )
            commands.append(command)
            credential_inputs.append(credential_input)

        def on_progress(index: int, total: int) -> None:
            self.root.after(
                0,
                lambda i=index, count=total: self._set_status(
                    f"Batch decode {i}/{count}"
                ),
            )

        def on_finished(error: Exception | None) -> None:
            self.root.after(0, self.status.stop)
            if error is None:
                self.root.after(
                    0, lambda: self._set_status("Batch decode complete")
                )
                self.root.after(
                    0,
                    lambda: self._add_history(
                        "Batch decode", "Success", f"{len(source_files)} files"
                    ),
                )
                return
            error_message = str(error)
            self.root.after(0, lambda: self._set_status("Batch decode failed"))
            self.root.after(
                0,
                lambda e=error_message: self._add_history(
                    "Batch decode", "Failed", e[:200]
                ),
            )
            self.root.after(
                0,
                lambda e=error_message: messagebox.showerror("Error", e),
            )

        def task():
            self.root.after(0, self.status.start)
            self.root.after(0, lambda: self._set_status("Batch decode in progress"))
            run_batch_commands(
                commands,
                credential_inputs=credential_inputs,
                on_progress=on_progress,
                on_finished=on_finished,
                destinations=destinations,
            )

        threading.Thread(target=task, daemon=True).start()
