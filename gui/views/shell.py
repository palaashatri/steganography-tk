"""Window setup, menus, settings and recent files."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from gui import branding, theme
from gui.constants import (
    AUDIO_FILE_EXTENSIONS,
    IMAGE_FILE_EXTENSIONS,
    SUPPORTED_FILE_EXTENSIONS,
    VIDEO_FILE_EXTENSIONS,
)
from gui.services import (
    _dialog_background,
    _select_carrier_for_path,
    _tk_file_patterns,
    get_quick_help_text,
)
from gui.widgets import (
    BUTTON_WIDTH,
    PADDING_LARGE,
    PADDING_MEDIUM,
    PADDING_SMALL,
    StatusBar,
    Tooltip,
)

try:
    from tkinterdnd2 import DND_FILES
except Exception:
    DND_FILES = None




class ShellMixin:
    """Window setup, menus, settings and recent files."""

    def _apply_native_theme(self) -> None:
        """Apply the brand theme (follows system appearance unless overridden)."""
        dark_mode = self._detect_dark_mode()
        if sys.platform == "darwin":
            try:
                self.root.tk.call(
                    "::tk::unsupported::MacWindowStyle",
                    "appearance",
                    self.root._w,
                    "darkaqua" if dark_mode else "aqua",
                )
            except Exception:
                pass
        theme.apply(self.root, "dark" if dark_mode else "light")
        theme.promote_primary_buttons(self.root)
        theme.recolor_classic_widgets(self.root)
        if sys.platform == "win32":
            try:
                import ctypes

                hwnd = ctypes.windll.user32.GetParent(self.root.winfo_id())
                ctypes.windll.dwmapi.DwmSetWindowAttribute(
                    hwnd, 20, ctypes.byref(ctypes.c_int(int(dark_mode))), 4
                )
            except Exception:
                pass

    def _system_dark_mode(self) -> bool:
        try:
            if sys.platform == "win32":
                import winreg

                key_path = (
                    r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
                )
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                    value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
                    return value == 0
            if sys.platform == "darwin":
                result = subprocess.run(
                    ["defaults", "read", "-g", "AppleInterfaceStyle"],
                    capture_output=True,
                    text=True,
                )
                return result.returncode == 0 and "Dark" in result.stdout
        except Exception:
            return False
        return False

    def _detect_dark_mode(self) -> bool:
        choice = os.environ.get("STEGO_THEME") or self.preferences.get(
            "theme", "system"
        )
        if choice == "dark":
            return True
        if choice == "light":
            return False
        return self._system_dark_mode()

    def _build_ui(self) -> None:
        # Header with title and toolbar
        header = ttk.Frame(self.root)
        header.pack(side=tk.TOP, fill=tk.X, padx=PADDING_MEDIUM, pady=PADDING_SMALL)

        # Branded gradient banner using the logo palette
        self.banner = theme.BrandBanner(header, self._logo_image)
        self.banner.pack(side=tk.TOP, fill=tk.X)

        # One row: quick actions followed by recent files
        toolbar_row = ttk.Frame(header)
        toolbar_row.pack(side=tk.TOP, fill=tk.X, pady=(4, 0))
        ttk.Button(toolbar_row, text="Open…", command=self._quick_open).pack(
            side=tk.LEFT, padx=2
        )
        ttk.Button(toolbar_row, text="Settings…", command=self._show_settings).pack(
            side=tk.LEFT, padx=2
        )
        ttk.Checkbutton(
            toolbar_row,
            text="Show Preview",
            variable=self.preview_visible,
            command=self._toggle_preview,
        ).pack(side=tk.LEFT, padx=PADDING_SMALL)
        self.recent_bar = ttk.Frame(toolbar_row)
        self.recent_bar.pack(side=tk.LEFT, padx=(PADDING_MEDIUM, 0))
        self._update_recent_files_ui()

        # Main content area
        content = ttk.Frame(self.root)
        content.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_SMALL, pady=PADDING_SMALL
        )
        content.columnconfigure(0, weight=1)
        content.columnconfigure(1, minsize=300)
        content.rowconfigure(0, weight=1)

        main_center = ttk.Frame(content)
        main_center.grid(row=0, column=0, sticky="nsew", padx=(0, PADDING_SMALL))
        main_center.rowconfigure(0, weight=1)
        main_center.columnconfigure(0, weight=1)

        self.notebook = ttk.Notebook(main_center)
        self.notebook.grid(row=0, column=0, sticky="nsew")

        # Clear any default tabs created by ttk.Notebook
        for tab_id in list(self.notebook.tabs()):
            self.notebook.forget(tab_id)

        # Preview panel (collapsible)
        self.preview_frame = ttk.Labelframe(content, text="Preview & Info")
        self.preview_frame.grid(row=0, column=1, sticky="nsew", pady=0)
        self.preview_frame.columnconfigure(0, weight=1)
        self.preview_frame.rowconfigure(0, weight=1)

        self._preview_image_ref = None
        self._preview_video_ref = None

        preview_scroll = ttk.Frame(self.preview_frame)
        preview_scroll.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_SMALL, pady=PADDING_SMALL
        )

        self.preview_boxes: dict[str, ttk.Labelframe] = {}
        image_box = ttk.Labelframe(preview_scroll, text="Image")
        image_box.pack(fill=tk.X, pady=(0, PADDING_SMALL))
        self.preview_boxes["image"] = image_box
        self.preview_image = ttk.Label(
            image_box, text="No image selected", anchor=tk.CENTER
        )
        self.preview_image.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_SMALL, pady=PADDING_SMALL
        )

        # File info display
        self.file_info_label = ttk.Label(
            image_box, text="", style="Muted.TLabel"
        )
        self.file_info_label.pack(
            fill=tk.X, padx=PADDING_SMALL, pady=(0, PADDING_SMALL)
        )

        audio_box = ttk.Labelframe(preview_scroll, text="Audio")
        audio_box.pack(fill=tk.X, pady=(0, PADDING_SMALL))
        self.preview_boxes["audio"] = audio_box
        self.preview_audio = ttk.Label(
            audio_box, text="No audio selected", wraplength=300, justify=tk.LEFT
        )
        self.preview_audio.pack(fill=tk.X, padx=PADDING_SMALL, pady=PADDING_SMALL)

        video_box = ttk.Labelframe(preview_scroll, text="Video")
        video_box.pack(fill=tk.X, pady=(0, PADDING_SMALL))
        self.preview_boxes["video"] = video_box
        self.preview_video = ttk.Label(
            video_box, text="No video selected", anchor=tk.CENTER
        )
        self.preview_video.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_SMALL, pady=PADDING_SMALL
        )

        pdf_box = ttk.Labelframe(preview_scroll, text="PDF")
        pdf_box.pack(fill=tk.X, pady=(0, PADDING_SMALL))
        self.preview_boxes["pdf"] = pdf_box
        self.preview_pdf = ttk.Label(
            pdf_box, text="No PDF selected", wraplength=300, justify=tk.LEFT
        )
        self.preview_pdf.pack(fill=tk.X, padx=PADDING_SMALL, pady=PADDING_SMALL)

        # Reorganized tabs by workflow - Create frames NOT as children of notebook yet
        tab_frames = {
            "Hide Data": ttk.Frame(self.root),
            "Reveal Data": ttk.Frame(self.root),
            "Advanced": ttk.Frame(self.root),
            "Batch Operations": ttk.Frame(self.root),
            "Analysis & Tools": ttk.Frame(self.root),
            "History": ttk.Frame(self.root),
        }

        # Now add them to the notebook
        for name, frame in tab_frames.items():
            self.notebook.add(frame, text=name)

        self.tabs = tab_frames

        # Final cleanup - remove any tabs that shouldn't be there
        for tab_id in list(self.notebook.tabs()):
            try:
                tab_text = self.notebook.tab(tab_id, "text")
                if tab_text not in self.tabs.keys():
                    self.notebook.forget(tab_id)
            except tk.TclError:
                self.notebook.forget(tab_id)

        # Build main tabs with sub-notebooks
        self._build_hide_data_tab(self.tabs["Hide Data"])
        self._build_reveal_data_tab(self.tabs["Reveal Data"])
        self._build_advanced_tab(self.tabs["Advanced"])
        self._build_batch_tab(self.tabs["Batch Operations"])
        self._build_tools_tab(self.tabs["Analysis & Tools"])
        self._build_history_tab(self.tabs["History"])

        self.status = StatusBar(self.root)
        # Pack before the expanding content so it is never clipped
        self.status.pack(side=tk.BOTTOM, fill=tk.X, before=content)

        self.root.bind_all("<<NotebookTabChanged>>", self._on_tab_changed, add="+")
        self.root.bind("<Configure>", self._on_resize, add="+")
        self._on_tab_changed()

    def _setup_keyboard_shortcuts(self) -> None:
        """Setup keyboard shortcuts (Command on macOS, Control elsewhere)."""
        mod = "Command" if sys.platform == "darwin" else "Control"
        self.root.bind(f"<{mod}-o>", lambda e: self._quick_open())
        self.root.bind(f"<{mod}-comma>", lambda e: self._show_settings())
        self.root.bind(f"<{mod}-w>", lambda e: self._on_close())
        self.root.bind(f"<{mod}-p>", lambda e: self._toggle_preview_shortcut())
        self.root.bind(f"<{mod}-slash>", lambda e: self._show_help())
        self.root.bind(f"<{mod}-question>", lambda e: self._show_help())
        self.root.bind("<F1>", lambda e: self._show_help())
        self.root.bind(
            f"<{mod}-y>", lambda e: self.notebook.select(self.tabs["History"])
        )
        for index, name in enumerate(self.tabs, start=1):
            self.root.bind(
                f"<{mod}-Key-{index}>",
                lambda e, tab=name: self.notebook.select(self.tabs[tab]),
            )

    def _toggle_preview_shortcut(self) -> None:
        self.preview_visible.set(not self.preview_visible.get())
        self._toggle_preview()

    def _build_menubar(self) -> None:
        """Create the native menu bar (app, File, Edit, View, Window, Help)."""
        mac = sys.platform == "darwin"
        mod_name = "Command" if mac else "Ctrl"

        def accel(key: str) -> dict[str, str]:
            return {"accelerator": f"{mod_name}+{key}"} if not mac else {
                "accelerator": f"Command-{key}"
            }

        menubar = tk.Menu(self.root)

        if mac:
            app_menu = tk.Menu(menubar, name="apple", tearoff=False)
            app_menu.add_command(
                label=f"About {branding.APP_NAME}", command=self._show_about
            )
            menubar.add_cascade(menu=app_menu)

        file_menu = tk.Menu(menubar, tearoff=False)
        file_menu.add_command(
            label="Open…", command=self._quick_open, **accel("O")
        )
        self.recent_menu = tk.Menu(file_menu, tearoff=False)
        file_menu.add_cascade(label="Open Recent", menu=self.recent_menu)
        file_menu.add_separator()
        file_menu.add_command(
            label="Close Window" if mac else "Exit",
            command=self._on_close,
            **accel("W"),
        )
        menubar.add_cascade(label="File", menu=file_menu)

        edit_menu = tk.Menu(menubar, tearoff=False)
        for label, event, key in (
            ("Cut", "<<Cut>>", "X"),
            ("Copy", "<<Copy>>", "C"),
            ("Paste", "<<Paste>>", "V"),
            ("Select All", "<<SelectAll>>", "A"),
        ):
            edit_menu.add_command(
                label=label,
                command=lambda ev=event: self._send_virtual_event(ev),
                **accel(key),
            )
        if not mac:
            edit_menu.add_separator()
            edit_menu.add_command(
                label="Settings…", command=self._show_settings, **accel(",")
            )
        menubar.add_cascade(label="Edit", menu=edit_menu)

        view_menu = tk.Menu(menubar, tearoff=False)
        view_menu.add_checkbutton(
            label="Show Preview Panel",
            variable=self.preview_visible,
            command=self._toggle_preview,
            **accel("P"),
        )
        view_menu.add_separator()
        for index, name in enumerate(self.tabs, start=1):
            view_menu.add_command(
                label=name,
                command=lambda tab=name: self.notebook.select(self.tabs[tab]),
                **accel(str(index)),
            )
        menubar.add_cascade(label="View", menu=view_menu)

        if mac:
            window_menu = tk.Menu(menubar, name="window", tearoff=False)
            window_menu.add_command(
                label="Minimize",
                command=self.root.iconify,
                **accel("M"),
            )
            menubar.add_cascade(label="Window", menu=window_menu)
            self.root.bind("<Command-m>", lambda e: self.root.iconify())

        help_menu = tk.Menu(menubar, name="help", tearoff=False)
        help_menu.add_command(
            label=f"{branding.APP_NAME} Help", command=self._show_help, accelerator="F1"
        )
        if not mac:
            help_menu.add_command(
                label=f"About {branding.APP_NAME}", command=self._show_about
            )
        menubar.add_cascade(label="Help", menu=help_menu)

        self.root.config(menu=menubar)
        self.menubar = menubar
        self._refresh_recent_menu()

    def _send_virtual_event(self, sequence: str) -> None:
        widget = self.root.focus_get()
        if widget is not None:
            widget.event_generate(sequence)

    def _refresh_recent_menu(self) -> None:
        menu = getattr(self, "recent_menu", None)
        if menu is None:
            return
        menu.delete(0, tk.END)
        if not self.recent_files:
            menu.add_command(label="No Recent Files", state=tk.DISABLED)
            return
        for path in self.recent_files:
            menu.add_command(
                label=Path(path).name,
                command=lambda p=path: self._load_file_to_appropriate_tab(p),
            )
        menu.add_separator()
        menu.add_command(label="Clear Menu", command=self._clear_recent_files)

    def _clear_recent_files(self) -> None:
        self.recent_files = []
        self._update_recent_files_ui()

    def _show_about(self) -> None:
        """Show the About dialog with the logo."""
        win = tk.Toplevel(self.root)
        win.title(f"About {branding.APP_NAME}")
        win.resizable(False, False)
        win.transient(self.root)
        win.configure(bg=theme.CURRENT.bg)
        logo = branding.load_logo(win, 128)
        if logo is not None:
            win._logo = logo  # keep reference
            ttk.Label(win, image=logo).pack(padx=48, pady=(30, 10))
        ttk.Label(win, text=branding.APP_NAME, style="Header.TLabel").pack()
        ttk.Label(
            win,
            text="LSB steganography for images and video frames,\n"
            "plus visible-metadata containers for audio, video and PDF.",
            style="Muted.TLabel",
            justify=tk.CENTER,
        ).pack(padx=24, pady=(6, 18))
        ttk.Button(
            win, text="Close", command=win.destroy, style="Primary.TButton"
        ).pack(pady=(0, 26))
        win.bind("<Escape>", lambda e: win.destroy())

    def _toggle_preview(self) -> None:
        """Toggle preview panel visibility."""
        self._layout_preview()
        self.root.update_idletasks()

    def _current_preview_kind(self) -> str | None:
        """Which preview suits the visible tab, if any."""
        outer = self.notebook.tab(self.notebook.select(), "text")
        if outer == "Advanced":
            return "video"
        if outer == "Batch Operations":
            return "image"
        if outer not in ("Hide Data", "Reveal Data"):
            return None
        for child in self.tabs[outer].winfo_children():
            if isinstance(child, ttk.Notebook) and child.select():
                label = child.tab(child.select(), "text")
                return {"Images": "image"}.get(label, label.lower())
        return None

    def _on_tab_changed(self, _event=None) -> None:
        if not getattr(self, "preview_boxes", None) or not self.notebook.select():
            return
        self._preview_kind = self._current_preview_kind()
        for kind, box in self.preview_boxes.items():
            if kind == self._preview_kind:
                box.pack(fill=tk.X, pady=(0, PADDING_SMALL))
            else:
                box.pack_forget()
        self._layout_preview()
        # Each form keeps its own file; show the one that is now on screen.
        self.root.after_idle(self._refresh_preview)

    def _on_resize(self, event) -> None:
        if event.widget is self.root:
            self._layout_preview()

    def _layout_preview(self) -> None:
        """Show the panel only when wanted, relevant and there is room."""
        width = self.root.winfo_width()
        roomy = width <= 1 or width >= 1100
        column = self.preview_frame.master
        if self.preview_visible.get() and self._preview_kind and roomy:
            column.columnconfigure(1, minsize=300)
            self.preview_frame.grid()
        else:
            # An empty column keeps its minimum width unless it is released.
            column.columnconfigure(1, minsize=0)
            self.preview_frame.grid_remove()

    def _quick_open(self) -> None:
        """Quick file open dialog."""
        path = filedialog.askopenfilename(
            title="Open File",
            filetypes=[
                ("All Supported", _tk_file_patterns(SUPPORTED_FILE_EXTENSIONS)),
                ("Images", _tk_file_patterns(IMAGE_FILE_EXTENSIONS)),
                ("Audio", _tk_file_patterns(AUDIO_FILE_EXTENSIONS)),
                ("Video", _tk_file_patterns(VIDEO_FILE_EXTENSIONS)),
                ("PDF", "*.pdf"),
                ("All Files", "*.*"),
            ],
        )
        if path:
            self._add_recent_file(path)
            self._load_file_to_appropriate_tab(path)

    def _show_help(self) -> None:
        """Show help dialog."""
        help_text = get_quick_help_text()
        win = tk.Toplevel(self.root)
        win.title("Help")
        win.geometry("600x500")
        win.transient(self.root)
        dialog_bg = _dialog_background(
            ttk.Style(self.root), dark_mode=self._detect_dark_mode()
        )

        win.configure(bg=dialog_bg)
        text = tk.Text(
            win,
            wrap=tk.WORD,
            padx=PADDING_LARGE,
            pady=PADDING_LARGE,
            **theme.text_options(),
        )
        text.pack(fill=tk.BOTH, expand=True, padx=PADDING_MEDIUM, pady=PADDING_MEDIUM)
        text.insert(tk.END, help_text)
        text.config(state=tk.DISABLED)

        ttk.Button(
            win, text="Close", command=win.destroy, style="Primary.TButton"
        ).pack(pady=PADDING_SMALL)

    def _load_preferences(self) -> dict:
        """Load user preferences."""
        pref_path = Path.home() / ".steg_preferences.json"
        if pref_path.exists():
            try:
                return json.loads(pref_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {}

    def _save_preferences(self) -> None:
        """Save user preferences."""
        pref_path = Path.home() / ".steg_preferences.json"
        self.preferences["geometry"] = self.root.geometry()
        self.preferences["recent_files"] = self.recent_files[:10]
        pref_path.write_text(
            json.dumps(self.preferences, indent=2), encoding="utf-8"
        )

    def _on_close(self) -> None:
        """Handle window close event."""
        if self._job is not None:
            self._job.cancel()
            self._job.wait(3)
        # Tk will never poll the job's result again, so remove what it left.
        self._discard_leftovers()
        if self._cleanup_paths:
            # The job did not stop in time; try again as the process exits.
            import atexit
            import shutil

            leftovers = list(self._cleanup_paths)

            def retry() -> None:
                for path in leftovers:
                    if path.is_dir():
                        shutil.rmtree(path, ignore_errors=True)
                    else:
                        path.unlink(missing_ok=True)

            atexit.register(retry)
        self._save_preferences()
        self.root.destroy()

    def _add_recent_file(self, path: str) -> None:
        """Add file to recent files list."""
        if path in self.recent_files:
            self.recent_files.remove(path)
        self.recent_files.insert(0, path)
        self.recent_files = self.recent_files[:10]
        self._update_recent_files_ui()

    def _update_recent_files_ui(self) -> None:
        """Update recent files display."""
        self._refresh_recent_menu()
        for widget in self.recent_bar.winfo_children():
            widget.destroy()

        if not self.recent_files:
            ttk.Label(
                self.recent_bar, text="Recent: None", style="Muted.TLabel"
            ).pack(side=tk.LEFT)
            return

        ttk.Label(self.recent_bar, text="Recent:", style="Muted.TLabel").pack(
            side=tk.LEFT, padx=(0, PADDING_SMALL)
        )
        for i, path in enumerate(self.recent_files[:5]):
            name = Path(path).name
            if len(name) > 25:
                name = name[:22] + "..."
            btn = ttk.Button(
                self.recent_bar,
                text=name,
                style="Chip.TButton",
                command=lambda p=path: self._load_file_to_appropriate_tab(p),
            )
            btn.pack(side=tk.LEFT, padx=2)
            Tooltip(btn, path)

    def _load_file_to_appropriate_tab(self, path: str) -> None:
        """Load file into the appropriate tab based on extension."""
        _select_carrier_for_path(
            path,
            carrier_vars=self.hide_data_carrier_vars,
            outer_notebook=self.notebook,
            hide_data_tab=self.tabs["Hide Data"],
            carrier_notebook=self.hide_data_notebook,
            carrier_tabs=self.hide_data_carrier_tabs,
        )

    def _show_settings(self) -> None:
        """Show settings dialog."""
        settings = tk.Toplevel(self.root)
        settings.title("Settings")
        settings.geometry("500x400")
        settings.transient(self.root)
        settings.grab_set()

        # Apply theme colors to toplevel window
        dialog_bg = _dialog_background(
            ttk.Style(self.root), dark_mode=self._detect_dark_mode()
        )
        if self._detect_dark_mode():
            settings.configure(bg=dialog_bg)
        else:
            settings.configure(bg=dialog_bg)

        notebook = ttk.Notebook(settings)
        notebook.pack(
            fill=tk.BOTH, expand=True, padx=PADDING_MEDIUM, pady=PADDING_MEDIUM
        )

        # Clear any default tabs
        for tab_id in list(notebook.tabs()):
            notebook.forget(tab_id)

        # General settings
        general = ttk.Frame(notebook)
        notebook.add(general, text="General")

        ttk.Label(general, text="Default Compression:").pack(
            anchor=tk.W, padx=PADDING_MEDIUM, pady=(PADDING_MEDIUM, 0)
        )
        compress_var = tk.BooleanVar(
            master=self.root, value=self.preferences.get("default_compress", False)
        )
        ttk.Checkbutton(
            general, text="Enable compression by default", variable=compress_var
        ).pack(anchor=tk.W, padx=PADDING_MEDIUM)

        ttk.Label(general, text="Default Method:").pack(
            anchor=tk.W, padx=PADDING_MEDIUM, pady=(PADDING_MEDIUM, 0)
        )
        method_var = tk.StringVar(
            master=self.root, value=self.preferences.get("default_method", "lsb")
        )
        ttk.Radiobutton(
            general, text="LSB (Simple)", variable=method_var, value="lsb"
        ).pack(anchor=tk.W, padx=PADDING_MEDIUM)
        ttk.Radiobutton(
            general,
            text="LSB-PRNG (Randomized)",
            variable=method_var,
            value="lsb-prng",
        ).pack(anchor=tk.W, padx=PADDING_MEDIUM)
        ttk.Radiobutton(
            general,
            text="LSB-Match (PRNG)",
            variable=method_var,
            value="lsb-match-prng",
        ).pack(anchor=tk.W, padx=PADDING_MEDIUM)

        ttk.Separator(general, orient=tk.HORIZONTAL).pack(
            fill=tk.X, padx=PADDING_MEDIUM, pady=PADDING_MEDIUM
        )

        ttk.Checkbutton(
            general,
            text="Show preview panel by default",
            variable=self.preview_visible,
        ).pack(anchor=tk.W, padx=PADDING_MEDIUM)

        # Appearance settings
        appearance = ttk.Frame(notebook)
        notebook.add(appearance, text="Appearance")

        ttk.Label(appearance, text="Theme:").pack(
            anchor=tk.W, padx=PADDING_MEDIUM, pady=(PADDING_MEDIUM, 0)
        )
        ttk.Label(
            appearance,
            text="Choose Dark, Light, or follow the system appearance.",
            style="Muted.TLabel",
        ).pack(anchor=tk.W, padx=PADDING_MEDIUM)
        theme_var = tk.StringVar(
            master=settings,
            value=self.preferences.get("theme", "system").capitalize(),
        )
        ttk.Combobox(
            appearance,
            textvariable=theme_var,
            values=("System", "Dark", "Light"),
            state="readonly",
            width=14,
        ).pack(anchor=tk.W, padx=PADDING_MEDIUM, pady=(PADDING_SMALL, 0))

        # Save button
        btn_frame = ttk.Frame(settings)
        btn_frame.pack(
            side=tk.BOTTOM, fill=tk.X, padx=PADDING_MEDIUM, pady=PADDING_MEDIUM
        )

        def save_settings():
            self.preferences["default_compress"] = compress_var.get()
            self.preferences["default_method"] = method_var.get()
            self.preferences["theme"] = theme_var.get().lower()
            self._save_preferences()
            self._apply_native_theme()
            settings.destroy()

        ttk.Button(
            btn_frame,
            text="Save",
            command=save_settings,
            width=BUTTON_WIDTH,
            style="Primary.TButton",
        ).pack(side=tk.RIGHT)
        ttk.Button(
            btn_frame, text="Cancel", command=settings.destroy, width=BUTTON_WIDTH
        ).pack(side=tk.RIGHT, padx=(0, PADDING_SMALL))
