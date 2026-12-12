"""Utilities tab, key vault and templates."""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import tkinter as tk
import zipfile
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from mutagen.id3 import ID3
from mutagen.mp4 import MP4
from PIL import Image, ImageSequence
from pypdf import PdfReader

from gui import theme
from gui.commands import (
    build_file_association_action,
    build_portable_decoder_action,
    build_qr_command,
    packaged_cli_path,
)
from gui.constants import (
    PORTABLE_DECODER_CREDENTIAL_NOTICE,
)
from gui.vault import (
    load_encrypted_vault,
    load_plaintext_templates,
    save_encrypted_vault,
    save_plaintext_templates,
    template_values_for_load,
)
from gui.widgets import (
    PADDING_SMALL,
    CapacityCalculator,
    MethodPicker,
)
from stego import (
    MP4_CONTAINER_EXTS,
)

try:
    from tkinterdnd2 import DND_FILES
except Exception:
    DND_FILES = None




class ToolsMixin:
    """Utilities tab, key vault and templates."""

    def _build_tools_tab(self, parent: ttk.Frame) -> None:
        """Analysis & Tools tab with sub-tabs."""
        sub_notebook = ttk.Notebook(parent)
        sub_notebook.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_SMALL, pady=PADDING_SMALL
        )

        # Clear default tabs
        for tab_id in list(sub_notebook.tabs()):
            sub_notebook.forget(tab_id)

        tools_frame = theme.ScrollFrame(sub_notebook)
        analysis_frame = theme.ScrollFrame(sub_notebook)

        sub_notebook.add(tools_frame, text="Tools")
        sub_notebook.add(analysis_frame, text="Analysis")

        self._build_tools_only(tools_frame.interior)
        self._build_analyze_tab(analysis_frame.interior)

    def _build_tools_only(self, parent: ttk.Frame) -> None:
        """Just the tools without analysis."""
        container = ttk.Frame(parent)
        container.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        help_box = ttk.Labelframe(container, text="Help")
        help_box.pack(fill=tk.X, pady=(0, 12))
        info = (
            "Use PNG for image steganography, select strong passwords, and test extraction before sharing files. "
            "PRNG methods require a key. Compression can increase capacity at the cost of predictability."
        )
        ttk.Label(help_box, text=info, wraplength=900, justify=tk.LEFT).pack(
            padx=10, pady=8
        )

        cap_box = ttk.Labelframe(container, text="Capacity Calculator")
        cap_box.pack(fill=tk.X)

        img_var = tk.StringVar(master=self.root)
        cap_var = tk.StringVar(master=self.root, value="RGB LSB capacity: ")
        self._file_row(
            cap_box,
            "Image file",
            img_var,
            filetypes=[("Images", "*.png *.jpg *.jpeg *.gif")],
        )
        ttk.Label(cap_box, textvariable=cap_var).pack(
            anchor=tk.W, padx=10, pady=(0, 8)
        )

        cap_request = [0]

        def update_cap(*_):
            cap_request[0] += 1
            token = cap_request[0]
            path = img_var.get()
            if not path:
                cap_var.set("RGB LSB capacity: ")
                return
            cap_var.set("RGB LSB capacity: calculating…")

            def done(cap, error) -> None:
                if token != cap_request[0]:
                    return  # the selection changed while this was running
                cap_var.set(
                    "RGB LSB capacity: unavailable"
                    if error is not None
                    else f"RGB LSB capacity: {CapacityCalculator.format_bytes(cap)}"
                )

            self._background(lambda: CapacityCalculator.image_lsb_capacity(path), done)

        img_var.trace_add("write", update_cap)

        vault_box = ttk.Labelframe(container, text="Key Vault")
        vault_box.pack(fill=tk.X, pady=(6, 0))

        key_name = tk.StringVar(master=self.root)
        key_value = tk.StringVar(master=self.root)
        master_pwd = tk.StringVar(master=self.root)

        ttk.Label(vault_box, text="Key name").pack(
            anchor=tk.W, padx=10, pady=(6, 0)
        )
        ttk.Entry(vault_box, textvariable=key_name).pack(fill=tk.X, padx=10)
        ttk.Label(vault_box, text="Key value").pack(
            anchor=tk.W, padx=10, pady=(6, 0)
        )
        ttk.Entry(vault_box, textvariable=key_value).pack(fill=tk.X, padx=10)
        ttk.Label(vault_box, text="Master password").pack(
            anchor=tk.W, padx=10, pady=(6, 0)
        )
        ttk.Entry(vault_box, textvariable=master_pwd, show="*").pack(
            fill=tk.X, padx=10
        )

        vault_btns = ttk.Frame(vault_box)
        vault_btns.pack(fill=tk.X, padx=10, pady=8)

        def vault_work(work, done) -> None:
            for button in (save_button, load_button):
                button.state(["disabled"])
            self._set_status("Unlocking key vault…")

            def finished(value, error) -> None:
                for button in (save_button, load_button):
                    button.state(["!disabled"])
                self._set_status("Ready")
                done(value, error)

            self._background(work, finished)

        def save_key():
            if not key_name.get() or not key_value.get() or not master_pwd.get():
                messagebox.showerror(
                    "Error", "Provide key name, key value, and master password."
                )
                return
            password, entry = master_pwd.get(), {key_name.get(): key_value.get()}

            def done(_value, error) -> None:
                if error is not None:
                    reason = str(error) or (
                        "The master password may be incorrect or the vault may be "
                        "damaged. The existing vault was not changed."
                    )
                    messagebox.showerror("Error", f"Could not save key: {reason}")
                    return
                messagebox.showinfo("Success", "Key saved.")

            vault_work(lambda: self._save_vault(password, entry), done)

        def load_key():
            if not key_name.get() or not master_pwd.get():
                messagebox.showerror(
                    "Error", "Provide key name and master password."
                )
                return
            name, password = key_name.get(), master_pwd.get()

            def done(keys, error) -> None:
                if error is not None:
                    messagebox.showerror(
                        "Error",
                        str(error) or "Wrong master password, or the vault is damaged.",
                    )
                elif name not in keys:
                    messagebox.showerror("Error", "Key not found in vault.")
                else:
                    key_value.set(keys[name])
                    self._copy_to_clipboard(keys[name])
                    messagebox.showinfo(
                        "Success", "Key loaded and copied to clipboard."
                    )

            vault_work(lambda: self._load_vault(password), done)

        save_button = ttk.Button(vault_btns, text="Save Key", command=save_key)
        save_button.pack(side=tk.LEFT)
        load_button = ttk.Button(vault_btns, text="Load Key", command=load_key)
        load_button.pack(side=tk.LEFT, padx=6)

        templates_box = ttk.Labelframe(container, text="Templates")
        templates_box.pack(fill=tk.X, pady=(6, 0))

        template_name = tk.StringVar(master=self.root)
        ttk.Label(templates_box, text="Template name").pack(
            anchor=tk.W, padx=10, pady=(6, 0)
        )
        ttk.Entry(templates_box, textvariable=template_name).pack(
            fill=tk.X, padx=10
        )

        tmpl_btns = ttk.Frame(templates_box)
        tmpl_btns.pack(fill=tk.X, padx=10, pady=8)

        def save_template():
            if not template_name.get():
                messagebox.showerror("Error", "Provide a template name.")
                return
            templates = self._load_templates()
            if not hasattr(self, "image_vars"):
                messagebox.showerror("Error", "Image tab is not initialized.")
                return
            templates[template_name.get()] = {
                "method": self.image_vars["method"].get(),
                "compress": str(self.image_vars["compress"].get()),
            }
            self._save_templates(templates)
            messagebox.showinfo("Success", "Template saved.")

        def load_template():
            if not template_name.get():
                messagebox.showerror("Error", "Provide a template name.")
                return
            templates = self._load_templates()
            if template_name.get() not in templates:
                messagebox.showerror("Error", "Template not found.")
                return
            if not hasattr(self, "image_vars"):
                messagebox.showerror("Error", "Image tab is not initialized.")
                return
            values = template_values_for_load(templates[template_name.get()])
            self.image_vars["method"].set(values.get("method", "lsb"))
            self.image_vars["prng_key"].set(values.get("prng_key", ""))
            self.image_vars["compress"].set(values.get("compress", False))
            messagebox.showinfo("Success", "Template loaded into Image tab.")

        ttk.Button(tmpl_btns, text="Save Template", command=save_template).pack(
            side=tk.LEFT
        )
        ttk.Button(tmpl_btns, text="Load Template", command=load_template).pack(
            side=tk.LEFT, padx=6
        )

        qr_box = ttk.Labelframe(container, text="QR Code Generator")
        qr_box.pack(fill=tk.X, pady=(6, 0))
        qr_text = tk.StringVar(master=self.root)
        qr_out = tk.StringVar(master=self.root)
        ttk.Label(qr_box, text="Text").pack(anchor=tk.W, padx=10, pady=(6, 0))
        ttk.Entry(qr_box, textvariable=qr_text).pack(fill=tk.X, padx=10)
        self._save_row(
            qr_box,
            "Output PNG",
            qr_out,
            def_ext=".png",
            filetypes=[("PNG", "*.png")],
        )

        self._action_button(
            qr_box,
            text="Generate QR",
            command=lambda: self._run_command(
                build_qr_command(qr_text.get(), qr_out.get()),
                "QR generate",
            ),
        ).pack(anchor=tk.W, padx=10, pady=(0, 10))

        portable_box = ttk.Labelframe(container, text="Portable Decoder")
        portable_box.pack(fill=tk.X, pady=(6, 0))
        port_in = tk.StringVar(master=self.root)
        port_out = tk.StringVar(master=self.root)
        port_method = tk.StringVar(master=self.root, value="auto")
        port_frame = tk.StringVar(master=self.root)

        self._file_row(
            portable_box, "Stego file", port_in, filetypes=[("All Files", "*.*")]
        )
        self._save_row(
            portable_box,
            "Output ZIP",
            port_out,
            def_ext=".zip",
            filetypes=[("ZIP", "*.zip")],
        )
        ttk.Label(
            portable_box,
            text=PORTABLE_DECODER_CREDENTIAL_NOTICE,
            wraplength=620,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, padx=10, pady=(4, 8))
        MethodPicker(portable_box, port_method, tk.StringVar(master=self.root)).pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )

        ttk.Label(portable_box, text="Video frame index").pack(anchor=tk.W, padx=10)
        ttk.Entry(portable_box, textvariable=port_frame).pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )

        def run_portable():
            stego_path = port_in.get()
            output_path = port_out.get()
            if not stego_path:
                messagebox.showerror("Error", "Select a stego file.")
                return
            if not output_path:
                messagebox.showerror("Error", "Select an output ZIP.")
                return

            method = port_method.get()
            arguments = {
                "method": None if method == "auto" else method,
                "frame": port_frame.get() or None,
            }
            if not getattr(sys, "frozen", False):
                try:
                    cmd = build_portable_decoder_action(
                        stego_path, output_path, frozen=False, **arguments
                    )
                except (OSError, TypeError, ValueError) as exc:
                    messagebox.showerror("Error", str(exc))
                    return
                assert cmd is not None
                self._run_command(cmd, "Portable decoder", output=output_path)
                return

            cli_path = packaged_cli_path()
            if self._start_job("Portable decoder") is None:
                return

            def work() -> None:
                build_portable_decoder_action(
                    stego_path,
                    output_path,
                    frozen=True,
                    cli_path=cli_path,
                    **arguments,
                )

            def done(_value, error) -> None:
                self._finish_job()
                if error is not None:
                    self._set_status("Portable decoder failed")
                    self._add_history("Portable decoder", "Failed", str(error)[:200])
                    messagebox.showerror("Error", str(error))
                    return
                self._set_status("Portable decoder complete")
                self._add_history(
                    "Portable decoder", "Success", f"Created {output_path}"
                )
                messagebox.showinfo(
                    "Success", f"Portable decoder created at {output_path}"
                )

            # Archive writing runs in-process here, so Cancel has nothing to stop.
            self.status.cancel_button.pack_forget()
            self._background(work, done)

        self._action_button(
            portable_box, text="Create Decoder", command=run_portable
        ).pack(
            anchor=tk.W, padx=10, pady=(0, 10)
        )

        assoc_box = ttk.Labelframe(container, text="File Association (Windows)")
        assoc_box.pack(fill=tk.X, pady=(6, 0))
        assoc_out = tk.StringVar(master=self.root)
        self._save_row(
            assoc_box,
            "Output .reg",
            assoc_out,
            def_ext=".reg",
            filetypes=[("Registry", "*.reg")],
        )

        def run_file_association():
            output_path = assoc_out.get()
            if not output_path:
                messagebox.showerror("Error", "Select an output .reg file.")
                return
            if getattr(sys, "frozen", False):
                if sys.platform != "win32":
                    messagebox.showerror(
                        "Error",
                        "Windows file associations are only supported by the Windows build.",
                    )
                    return
                try:
                    registry = build_file_association_action(
                        output_path, frozen=True, cli_path=packaged_cli_path()
                    )
                    assert isinstance(registry, str)
                    Path(output_path).write_text(registry, encoding="utf-8")
                except (OSError, TypeError, ValueError) as exc:
                    messagebox.showerror("Error", str(exc))
                    return
                messagebox.showinfo(
                    "Success", f"File association registry saved to {output_path}"
                )
                return

            try:
                command = build_file_association_action(output_path, frozen=False)
            except (OSError, TypeError, ValueError) as exc:
                messagebox.showerror("Error", str(exc))
                return
            assert isinstance(command, list)
            self._run_command(command, "File association")

        ttk.Button(
            assoc_box,
            text="Generate .reg",
            command=run_file_association,
        ).pack(anchor=tk.W, padx=10, pady=(0, 10))

        meta_box = ttk.Labelframe(container, text="Metadata Viewer")
        meta_box.pack(fill=tk.X, pady=(6, 0))
        meta_file = tk.StringVar(master=self.root)
        self._file_row(
            meta_box, "File", meta_file, filetypes=[("All Files", "*.*")]
        )
        meta_text = tk.StringVar(master=self.root, value="")

        meta_request = [0]

        def forget_meta(*_args) -> None:
            # A different file invalidates any lookup still running.
            meta_request[0] += 1
            meta_text.set("")

        meta_file.trace_add("write", forget_meta)

        def collect_meta(path: str) -> str:
            info = []
            try:
                size = Path(path).stat().st_size
                info.append(f"Size: {CapacityCalculator.format_bytes(size)}")
            except Exception:
                pass
            ext = Path(path).suffix.lower()
            try:
                if ext in (".png", ".jpg", ".jpeg", ".gif"):
                    with Image.open(path) as img:
                        info.append(f"Image: {img.size[0]}x{img.size[1]}")
                        if ext == ".gif":
                            info.append(
                                f"Frames: {sum(1 for _ in ImageSequence.Iterator(img))}"
                            )
                elif ext == ".mp3":
                    tags = ID3(path)
                    info.append(f"MP3 tags: {len(tags.keys())}")
                elif ext in MP4_CONTAINER_EXTS:
                    tags = MP4(path)
                    info.append(f"MP4-family tags: {len(tags.keys())}")
                elif ext == ".pdf":
                    reader = PdfReader(path)
                    info.append(f"Pages: {len(reader.pages)}")
            except Exception as exc:
                info.append(f"Metadata error: {exc}")
            return " | ".join(info)

        def view_meta():
            path = meta_file.get()
            if not path:
                messagebox.showerror("Error", "Select a file.")
                return
            meta_request[0] += 1
            token = meta_request[0]
            meta_text.set("Reading…")

            def done(value, error) -> None:
                if token != meta_request[0]:
                    return
                meta_text.set(f"Metadata error: {error}" if error else value)

            # A long GIF or large PDF must not freeze the window.
            self._background(lambda: collect_meta(path), done)

        ttk.Button(meta_box, text="View Metadata", command=view_meta).pack(
            anchor=tk.W, padx=10, pady=(0, 8)
        )
        ttk.Label(meta_box, textvariable=meta_text).pack(
            anchor=tk.W, padx=10, pady=(0, 8)
        )

        hash_box = ttk.Labelframe(container, text="Data Integrity Check (SHA256)")
        hash_box.pack(fill=tk.X, pady=(6, 0))
        hash_file = tk.StringVar(master=self.root)
        hash_result = tk.StringVar(master=self.root, value="")
        self._file_row(
            hash_box, "File", hash_file, filetypes=[("All Files", "*.*")]
        )

        hash_request = [0]

        def calc_hash():
            path = hash_file.get()
            if not path:
                messagebox.showerror("Error", "Select a file.")
                return

            def work() -> str:
                digest = hashlib.sha256()
                with open(path, "rb") as source:
                    for chunk in iter(lambda: source.read(1 << 20), b""):
                        digest.update(chunk)
                return digest.hexdigest()

            hash_request[0] += 1
            token = hash_request[0]

            def done(value, error) -> None:
                if token != hash_request[0]:
                    return  # a newer hash was requested; keep its result
                if error is not None:
                    hash_result.set("")
                    messagebox.showerror("Error", str(error))
                else:
                    hash_result.set(value)

            hash_result.set("Computing…")
            self._background(work, done)

        ttk.Button(hash_box, text="Compute Hash", command=calc_hash).pack(
            anchor=tk.W, padx=10, pady=(0, 8)
        )
        ttk.Entry(hash_box, textvariable=hash_result).pack(
            fill=tk.X, padx=10, pady=(0, 8)
        )

        browser_box = ttk.Labelframe(container, text="File Browser")
        browser_box.pack(fill=tk.BOTH, expand=True, pady=(6, 0))
        dir_var = tk.StringVar(master=self.root, value=str(Path.home()))

        dir_row = ttk.Frame(browser_box)
        dir_row.pack(fill=tk.X, padx=10, pady=(6, 6))
        ttk.Label(dir_row, text="Folder").pack(side=tk.LEFT)
        ttk.Entry(dir_row, textvariable=dir_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=8
        )
        ttk.Button(
            dir_row,
            text="Browse",
            command=lambda: dir_var.set(filedialog.askdirectory()),
        ).pack(side=tk.LEFT)

        file_list = tk.Listbox(browser_box, height=6)
        file_list.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 8))

        def refresh_list(*_):
            file_list.delete(0, tk.END)
            try:
                for name in sorted(os.listdir(dir_var.get())):
                    file_list.insert(tk.END, name)
            except Exception as exc:
                file_list.insert(tk.END, f"Error: {exc}")

        dir_var.trace_add("write", refresh_list)
        refresh_list()

        gallery_box = ttk.Labelframe(container, text="Gallery Builder")
        gallery_box.pack(fill=tk.X, pady=(6, 0))

        gallery_files: list[str] = []
        gallery_list = tk.Listbox(gallery_box, height=5)
        gallery_list.pack(fill=tk.X, padx=10, pady=6)

        def add_gallery_files():
            paths = filedialog.askopenfilenames(
                filetypes=[("Images", "*.png *.jpg *.jpeg *.gif")]
            )
            for p in paths:
                if p not in gallery_files:
                    gallery_files.append(p)
                    gallery_list.insert(tk.END, p)

        def remove_gallery_files():
            sel = gallery_list.curselection()
            for idx in reversed(sel):
                gallery_files.pop(idx)
                gallery_list.delete(idx)

        gallery_btns = ttk.Frame(gallery_box)
        gallery_btns.pack(fill=tk.X, padx=10, pady=(0, 6))
        ttk.Button(gallery_btns, text="Add Images", command=add_gallery_files).pack(
            side=tk.LEFT
        )
        ttk.Button(
            gallery_btns, text="Remove Selected", command=remove_gallery_files
        ).pack(side=tk.LEFT, padx=6)

        gallery_out = tk.StringVar(master=self.root)
        self._save_row(
            gallery_box,
            "Output ZIP",
            gallery_out,
            def_ext=".zip",
            filetypes=[("ZIP", "*.zip")],
        )

        gallery_busy = [False]

        def build_gallery():
            if not gallery_files:
                messagebox.showerror("Error", "Add at least one image.")
                return
            if not gallery_out.get():
                messagebox.showerror("Error", "Select an output zip.")
                return
            if gallery_busy[0]:
                return
            target = gallery_out.get()
            files = list(gallery_files)
            gallery_busy[0] = True
            gallery_button.state(["disabled"])

            def build() -> None:
                # Write beside the target and move it into place only once the
                # archive is complete, so an interrupted build never leaves a
                # truncated ZIP at the destination.
                fd, partial = tempfile.mkstemp(
                    prefix=".stego-zip-", dir=Path(target).parent
                )
                os.close(fd)
                try:
                    with zipfile.ZipFile(
                        partial, "w", compression=zipfile.ZIP_DEFLATED
                    ) as zf:
                        for p in files:
                            zf.write(p, arcname=Path(p).name)
                    os.replace(partial, target)
                finally:
                    Path(partial).unlink(missing_ok=True)

            def done(_value, error) -> None:
                gallery_busy[0] = False
                gallery_button.state(["!disabled"])
                if error is not None:
                    messagebox.showerror("Error", f"Could not create the ZIP: {error}")
                else:
                    messagebox.showinfo(
                        "Success", "Gallery zip created. Embed it as a payload file."
                    )

            # Compressing many large images must not freeze the window.
            self._background(build, done)

        gallery_button = ttk.Button(
            gallery_box, text="Create Gallery ZIP", command=build_gallery
        )
        gallery_button.pack(anchor=tk.W, padx=10, pady=(0, 10))

    def _vault_path(self) -> Path:
        return Path.home() / ".steg_keys.json"

    def _load_vault(self, master_password: str) -> dict[str, str]:
        return load_encrypted_vault(self._vault_path(), master_password)

    def _save_vault(self, master_password: str, payload: dict[str, str]) -> None:
        save_encrypted_vault(self._vault_path(), master_password, payload)

    def _templates_path(self) -> Path:
        return Path.home() / ".steg_templates.json"

    def _load_templates(self) -> dict[str, dict[str, str]]:
        return load_plaintext_templates(self._templates_path())

    def _save_templates(self, templates: dict[str, dict[str, str]]) -> None:
        save_plaintext_templates(self._templates_path(), templates)

    def _copy_to_clipboard(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
