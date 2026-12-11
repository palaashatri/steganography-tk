"""Image analysis."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from PIL import Image, ImageChops

from stego import (
    FLAG_COMPRESSED,
    FLAG_ENCRYPTED,
    FLAG_LSB_MATCH,
    FLAG_PAYLOAD_IMAGE,
    FLAG_PRNG,
    extract_image_header,
    extract_stego_data_from_image,
    load_image,
    parse_header,
)
from stego.detect import lsb_pair_chi_square

from gui.services import (
    compute_psnr,
    format_pair_chi_square_feedback,
)

try:
    from tkinterdnd2 import DND_FILES
except Exception:
    DND_FILES = None


class AnalysisMixin:
    """Image analysis."""

    def _build_analyze_tab(self, parent: ttk.Frame) -> None:
        container = ttk.Frame(parent)
        container.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        def add_result_label(
            label_parent: ttk.Labelframe,
            textvariable: tk.StringVar,
            bottom_padding: int,
        ) -> None:
            label = ttk.Label(
                label_parent,
                textvariable=textvariable,
                justify=tk.LEFT,
            )
            label.pack(
                anchor=tk.W,
                fill=tk.X,
                padx=10,
                pady=(0, bottom_padding),
            )
            label.bind(
                "<Configure>",
                lambda event: event.widget.configure(
                    wraplength=max(1, event.width)
                ),
                add="+",
            )

        compare = ttk.Labelframe(container, text="Image Comparison")
        compare.pack(fill=tk.X)

        original_var = tk.StringVar(master=self.root)
        stego_var = tk.StringVar(master=self.root)
        diff_out = tk.StringVar(master=self.root)
        result_var = tk.StringVar(master=self.root, value="")

        self._file_row(
            compare,
            "Original image",
            original_var,
            filetypes=[("Images", "*.png *.jpg *.jpeg *.gif")],
        )
        self._file_row(
            compare,
            "Stego image",
            stego_var,
            filetypes=[("Images", "*.png *.jpg *.jpeg *.gif")],
        )
        self._save_row(
            compare,
            "Diff output (optional)",
            diff_out,
            def_ext=".png",
            filetypes=[("PNG", "*.png")],
        )

        ttk.Button(
            compare,
            text="Analyze",
            command=lambda: self._analyze_images(
                original_var.get(), stego_var.get(), diff_out.get(), result_var
            ),
        ).pack(anchor=tk.W, padx=10, pady=(0, 10))

        add_result_label(compare, result_var, bottom_padding=10)

        detect = ttk.Labelframe(container, text="Stego Detection")
        detect.pack(fill=tk.X, pady=(12, 0))

        detect_image = tk.StringVar(master=self.root)
        detect_method = tk.StringVar(master=self.root, value="lsb")
        detect_prng = tk.StringVar(master=self.root)
        detect_result = tk.StringVar(master=self.root, value="")

        self._file_row(
            detect,
            "Image",
            detect_image,
            filetypes=[("Images", "*.png *.jpg *.jpeg *.gif")],
        )

        detect_row = ttk.Frame(detect)
        detect_row.pack(fill=tk.X, padx=10, pady=(0, 8))
        ttk.Label(detect_row, text="Method").pack(side=tk.LEFT)
        ttk.Combobox(
            detect_row,
            textvariable=detect_method,
            state="readonly",
            values=["lsb", "lsb-prng", "lsb-match-prng"],
            width=18,
        ).pack(side=tk.LEFT, padx=8)
        ttk.Label(detect_row, text="PRNG key").pack(side=tk.LEFT, padx=(16, 0))
        ttk.Entry(detect_row, textvariable=detect_prng, width=28).pack(
            side=tk.LEFT, padx=8
        )

        ttk.Button(
            detect,
            text="Detect",
            command=lambda: self._detect_image(
                detect_image.get(),
                detect_method.get(),
                detect_prng.get(),
                detect_result,
            ),
        ).pack(anchor=tk.W, padx=10, pady=(0, 8))

        add_result_label(detect, detect_result, bottom_padding=8)

        security = ttk.Labelframe(container, text="Security Analysis")
        security.pack(fill=tk.X, pady=(12, 0))

        sec_image = tk.StringVar(master=self.root)
        sec_method = tk.StringVar(master=self.root, value="lsb")
        sec_prng = tk.StringVar(master=self.root)
        sec_result = tk.StringVar(master=self.root, value="")

        self._file_row(
            security,
            "Image",
            sec_image,
            filetypes=[("Images", "*.png *.jpg *.jpeg *.gif")],
        )
        sec_row = ttk.Frame(security)
        sec_row.pack(fill=tk.X, padx=10, pady=(0, 8))
        ttk.Label(sec_row, text="Method").pack(side=tk.LEFT)
        ttk.Combobox(
            sec_row,
            textvariable=sec_method,
            state="readonly",
            values=["lsb", "lsb-prng", "lsb-match-prng"],
            width=18,
        ).pack(side=tk.LEFT, padx=8)
        ttk.Label(sec_row, text="PRNG key").pack(side=tk.LEFT, padx=(16, 0))
        ttk.Entry(sec_row, textvariable=sec_prng, width=28).pack(
            side=tk.LEFT, padx=8
        )

        ttk.Button(
            security,
            text="Rate Security",
            command=lambda: self._security_analysis(
                sec_image.get(), sec_method.get(), sec_prng.get(), sec_result
            ),
        ).pack(anchor=tk.W, padx=10, pady=(0, 8))
        add_result_label(security, sec_result, bottom_padding=8)

    def _analyze_images(
        self, original: str, stego: str, diff_out: str, result_var: tk.StringVar
    ) -> None:
        if not original or not stego:
            messagebox.showerror("Error", "Select both original and stego images.")
            return
        try:
            img_a = Image.open(original).convert("RGB")
            img_b = Image.open(stego).convert("RGB")
            if img_a.size != img_b.size:
                messagebox.showerror(
                    "Error", "Images must be the same size for comparison."
                )
                return
            diff = ImageChops.difference(img_a, img_b)
            psnr = compute_psnr(img_a, img_b)
            if diff_out:
                diff.save(diff_out)
            result = f"PSNR: {psnr:.2f} dB"
            if diff_out:
                result += f" | Diff saved: {diff_out}"
            result_var.set(result)
            self._add_history("Analyze", "Success", result)
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def _detect_image(
        self,
        image_path: str,
        method: str,
        prng_key: str,
        result_var: tk.StringVar,
    ) -> None:
        if not image_path:
            messagebox.showerror("Error", "Select an image.")
            return
        try:
            image = load_image(image_path)
            heuristic = format_pair_chi_square_feedback(lsb_pair_chi_square(image))
            if method not in ("lsb", "lsb-prng", "lsb-match-prng"):
                raise ValueError("Unknown method")
            if method != "lsb" and not prng_key:
                messagebox.showerror("Error", "PRNG key required for PRNG methods.")
                return
            try:
                header = extract_image_header(image, method, prng_key)
            except ValueError:
                result_var.set(f"No stego header detected. {heuristic}")
                return

            flags = []
            if header.flags & FLAG_ENCRYPTED:
                flags.append("Encrypted")
            if header.flags & FLAG_PRNG:
                flags.append("PRNG")
            if header.flags & FLAG_LSB_MATCH:
                flags.append("LSB-match")
            if header.flags & FLAG_COMPRESSED:
                flags.append("Compressed")
            payload = (
                "Image" if (header.flags & FLAG_PAYLOAD_IMAGE) else "Text/File"
            )
            result = (
                f"Stego header detected | Payload: {payload} | "
                f"Flags: {', '.join(flags) or 'None'}\n{heuristic}"
            )
            result_var.set(result)
            self._add_history("Detect", "Success", result)
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def _security_analysis(
        self,
        image_path: str,
        method: str,
        prng_key: str,
        result_var: tk.StringVar,
    ) -> None:
        if not image_path:
            messagebox.showerror("Error", "Select an image.")
            return
        try:
            stego_data = extract_stego_data_from_image(
                load_image(image_path), method, prng_key
            )
            header = parse_header(stego_data)
            flags = header.flags
            score = 0
            if flags & FLAG_ENCRYPTED:
                score += 2
            if flags & FLAG_PRNG:
                score += 2
            if flags & FLAG_LSB_MATCH:
                score += 1
            if flags & FLAG_COMPRESSED:
                score += 1
            rating = "Low"
            if score >= 4:
                rating = "High"
            elif score >= 2:
                rating = "Medium"
            result = (
                f"Security setting score: {rating} (score {score}); "
                "this is a configuration summary, not a security guarantee."
            )
            result_var.set(result)
            self._add_history("Security analysis", "Success", result)
        except Exception as exc:
            messagebox.showerror("Error", str(exc))
