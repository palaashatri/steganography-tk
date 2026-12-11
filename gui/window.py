"""The main window."""

from __future__ import annotations

import sys
import tkinter as tk

from gui import branding, theme
from gui.views.shell import ShellMixin
from gui.views.hide import HideMixin
from gui.views.reveal import RevealMixin
from gui.views.tools import ToolsMixin
from gui.views.batch import BatchMixin
from gui.views.analysis import AnalysisMixin
from gui.views.panels import PanelsMixin
from gui.views.actions import ActionsMixin
from gui.widgets import HistoryItem


class SteganographyGUI(
    ShellMixin,
    HideMixin,
    RevealMixin,
    ToolsMixin,
    BatchMixin,
    AnalysisMixin,
    PanelsMixin,
    ActionsMixin,
):
    """Main application window, assembled from one mixin per area."""

    def __init__(self, root: tk.Tk, dnd_available: bool = False):
        self.dnd_available = dnd_available
        self.root = root
        self.root.title(branding.APP_NAME)

        # Disable macOS window tabbing to prevent "tk" tab
        if sys.platform == "darwin":
            try:
                # Removed moveableModal - it breaks window controls
                # Also try to prevent automatic tab creation
                self.root.createcommand(
                    "::tk::mac::ShowPreferences", self._show_settings
                )
                self.root.createcommand("::tk::mac::Quit", self._on_close)
                self.root.createcommand(
                    "tkAboutDialog", lambda: self._show_about()
                )
            except Exception:
                pass

        # Enable DPI awareness on Windows
        if sys.platform == "win32":
            try:
                from ctypes import windll

                windll.shcore.SetProcessDpiAwareness(1)
            except Exception:
                pass

        self.root.geometry("1400x920")
        self.root.minsize(1100, 750)
        self.history: list[HistoryItem] = []
        self.preview_visible = tk.BooleanVar(master=self.root, value=True)
        self.recent_files: list[str] = []
        self.preferences = self._load_preferences()

        # Restore window geometry
        if "geometry" in self.preferences:
            try:
                self.root.geometry(self.preferences["geometry"])
            except Exception:
                pass

        # Logo on window/Dock/taskbar instead of the default Python icon
        self._icon_refs = branding.apply_app_identity(self.root)
        self._logo_image = branding.load_logo(self.root, 52)

        # Theme first so classic tk widgets pick up palette defaults
        theme.apply(self.root, "dark" if self._detect_dark_mode() else "light")

        # Build UI, then re-apply (live widgets)
        self._build_ui()
        self._apply_native_theme()
        self._setup_keyboard_shortcuts()
        self._build_menubar()

        # Save window geometry on close
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
