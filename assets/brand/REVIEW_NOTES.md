# Design review checklist

The new rendered icon **and all 14 binary assets** are committed in this branch: PNG sizes 16–1024px, ICO, ICNS, wordmark, social preview and source crop. The rejected generic SVG placeholders have been removed.

- [x] Export and verify PNG/ICO/ICNS formats
- [x] Check alpha at 16/24/32px (transparent corners, no opaque box or white/black halo; every size has >900 distinct pixels at 32px and >240 at 16px)
- [ ] Verify glyph legibility at 16/24/32px with a human or vision review (the vision review service was unavailable in the verification environment)
- [ ] Produce native-resolution 1024px artwork if needed; large files currently upscale roughly 248px sheet crops
- [x] Integrate approved art into application launcher/installer/resource paths: the GUI sets the window/Dock/taskbar icon via `gui/branding.py`, and the Windows/macOS PyInstaller release builds now pass `--icon` plus `--add-data` so frozen builds ship the brand assets

Leave this proposal in **draft**. Do not merge automatically.
