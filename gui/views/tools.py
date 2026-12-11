"""Utilities tab, key vault and templates."""

from __future__ import annotations

import hashlib
import os
import sys
import threading
import zipfile
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from mutagen.id3 import ID3
from mutagen.mp4 import MP4
from PIL import Image, ImageSequence
from pypdf import PdfReader

from stego import (
    MP4_CONTAINER_EXTS,
)

from gui import theme
from gui.constants import (
    PORTABLE_DECODER_CREDENTIAL_NOTICE,
)
from gui.vault import (
    load_encrypted_vault,
    save_encrypted_vault,
    load_plaintext_templates,
    save_plaintext_templates,
    template_values_for_load,
)
from gui.commands import (
    packaged_cli_path,
    build_qr_command,
    build_portable_decoder_action,
    build_file_association_action,
)
from gui.widgets import (
    PADDING_SMALL,
    CapacityCalculator,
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

        def update_cap(*_):
            if img_var.get():
                cap = CapacityCalculator.image_lsb_capacity(img_var.get())
                cap_var.set(
                    f"RGB LSB capacity: {CapacityCalculator.format_bytes(cap)}"
                )
            else:
                cap_var.set("RGB LSB capacity: ")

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

        def save_key():
            if not key_name.get() or not key_value.get() or not master_pwd.get():
                messagebox.showerror(
                    "Error", "Provide key name, key value, and master password."
                )
                return
            try:
                self._save_vault(
                    master_pwd.get(), {key_name.get(): key_value.get()}
                )
            except Exception as exc:
                reason = str(exc) or (
                    "The master password may be incorrect or the vault may be damaged. "
                    "The existing vault was not changed."
                )
                messagebox.showerror("Error", f"Could not save key: {reason}")
                return
            messagebox.showinfo("Success", "Key saved.")

        def load_key():
            if not key_name.get() or not master_pwd.get():
                messagebox.showerror(
                    "Error", "Provide key name and master password."
                )
                return
            keys = self._load_vault(master_pwd.get())
            if key_name.get() not in keys:
                messagebox.showerror("Error", "Key not found in vault.")
                return
            value = keys[key_name.get()]
            key_value.set(value)
            self._copy_to_clipboard(value)
            messagebox.showinfo("Success", "Key loaded and copied to clipboard.")

        ttk.Button(vault_btns, text="Save Key", command=save_key).pack(side=tk.LEFT)
        ttk.Button(vault_btns, text="Load Key", command=load_key).pack(
            side=tk.LEFT, padx=6
        )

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

        ttk.Button(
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
        port_method = tk.StringVar(master=self.root, value="lsb")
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
        port_row = ttk.Frame(portable_box)
        port_row.pack(fill=tk.X, padx=10, pady=(0, 8))
        ttk.Label(port_row, text="Method").pack(side=tk.LEFT)
        ttk.Combobox(
            port_row,
            textvariable=port_method,
            state="readonly",
            values=["lsb", "lsb-prng", "lsb-match-prng"],
            width=18,
        ).pack(side=tk.LEFT, padx=8)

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

            arguments = {
                "method": port_method.get() or None,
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
                self._run_command(cmd, "Portable decoder")
                return

            def task():
                self.root.after(
                    0, lambda: self._set_status("Portable decoder in progress")
                )
                self.root.after(0, self.status.start)
                try:
                    build_portable_decoder_action(
                        stego_path,
                        output_path,
                        frozen=True,
                        cli_path=packaged_cli_path(),
                        **arguments,
                    )
                except Exception as exc:
                    error = str(exc)
                    self.root.after(0, self.status.stop)
                    self.root.after(
                        0, lambda: self._set_status("Portable decoder failed")
                    )
                    self.root.after(
                        0,
                        lambda: self._add_history(
                            "Portable decoder", "Failed", error[:200]
                        ),
                    )
                    self.root.after(
                        0, lambda e=error: messagebox.showerror("Error", e)
                    )
                    return

                self.root.after(0, self.status.stop)
                self.root.after(
                    0, lambda: self._set_status("Portable decoder complete")
                )
                self.root.after(
                    0,
                    lambda: self._add_history(
                        "Portable decoder", "Success", f"Created {output_path}"
                    ),
                )
                self.root.after(
                    0,
                    lambda: messagebox.showinfo(
                        "Success", f"Portable decoder created at {output_path}"
                    ),
                )

            threading.Thread(target=task, daemon=True).start()

        ttk.Button(portable_box, text="Create Decoder", command=run_portable).pack(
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

        def view_meta():
            path = meta_file.get()
            if not path:
                messagebox.showerror("Error", "Select a file.")
                return
            info = []
            try:
                size = Path(path).stat().st_size
                info.append(f"Size: {CapacityCalculator.format_bytes(size)}")
            except Exception:
                pass
            ext = Path(path).suffix.lower()
            try:
                if ext in (".png", ".jpg", ".jpeg", ".gif"):
                    img = Image.open(path)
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
            meta_text.set(" | ".join(info))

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

        def calc_hash():
            path = hash_file.get()
            if not path:
                messagebox.showerror("Error", "Select a file.")
                return
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
            hash_result.set(h.hexdigest())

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

        def build_gallery():
            if not gallery_files:
                messagebox.showerror("Error", "Add at least one image.")
                return
            if not gallery_out.get():
                messagebox.showerror("Error", "Select an output zip.")
                return
            with zipfile.ZipFile(
                gallery_out.get(), "w", compression=zipfile.ZIP_DEFLATED
            ) as zf:
                for p in gallery_files:
                    zf.write(p, arcname=Path(p).name)
            messagebox.showinfo(
                "Success", "Gallery zip created. Embed it as a payload file."
            )

        ttk.Button(
            gallery_box, text="Create Gallery ZIP", command=build_gallery
        ).pack(anchor=tk.W, padx=10, pady=(0, 10))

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
