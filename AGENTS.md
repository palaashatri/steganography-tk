# AGENTS.md — steganography-tk

A Python 3 Tkinter desktop app plus CLI for hiding data: LSB steganography in images (password- or key-derived pixel permutation, optional AES-256-GCM encryption with PBKDF2-SHA256 at 600k iterations), and embedding payloads in MP3/MP4 files.

## Current state (verified 2026-12-04) — read before changing anything

The default branch is **`gui`**, and the completion plan in
[`docs/superpowers/plans/2026-10-24-steganography-tool-completion.md`](docs/superpowers/plans/2026-10-24-steganography-tool-completion.md)
is implemented (all tasks checked):

- The modular `stego/` package (`core`, `image`, `audio`, `video`, `pdf`, `utils`, `detect`) and the `gui/` package are merged; `gui.py`, `test.py`, `pyvenv.cfg`, and `stego.py` are gone. The GUI calls the library directly or uses `sys.executable` with a path relative to `__file__`.
- Image and video-frame modes write lossless output only (PNG / FFV1 MKV), enforce exact envelope capacity including header, salt, nonce, and GCM-tag overhead, and reject lossy suffixes. New encrypted payloads use a versioned header authenticated as AES-GCM AAD; version 1 payloads still decode.
- MP3/MP4/audio/video/PDF embedding is labelled **visible metadata storage**, is size-bounded by `MAX_METADATA_STEGO_BYTES` (1,000,000 bytes), and is described as non-steganographic in the UI and README. GIF-frame modes are removed.
- The GUI has a live capacity meter, Tcl drag-and-drop path normalization, a heuristic LSB pair chi-square self-check, and a single cross-platform CI matrix with Xvfb GUI runs and published-release-only Windows/macOS assets.

Verification (the full suite is 310 non-GUI + 85 GUI tests = 395):

- CI on PR #9 head `9cf1a4a1` (2026-12-02, Python 3.14): **395 passed, 0 failed,
  0 skipped** on each of ubuntu-latest (GUI under Xvfb), macos-latest,
  windows-latest and the Docker test target.
- Docker test target, re-run 2026-12-04 (`docker build --target test -t stego-test .`
  then `docker run --rm stego-test`): **395 passed, 15 warnings**.
- Non-GUI subset `pytest -q --ignore=tests/test_gui.py`, re-run 2026-12-04:
  **310 passed** in the Docker test image with no display, and **310 passed** on
  macOS with Python 3.13.
- The GUI suite could not run on the author's Windows dev box (2026-12-02): its
  host Python is missing Tcl (`init.tcl`). Only the non-GUI subset ran there, so
  GUI behaviour is verified by CI and the Docker target, not on that host.

## Commands (on `gui`)

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
python3 app.py encode --image cover.png --out stego.png --message "hi" [--password pw]
python3 app.py decode --image stego.png --out secret.txt [--password pw]
python3 app.py -h          # audio-/video-/pdf-encode|decode store visible metadata; also video-frame-*, qr, ...
python3 gui/main.py        # desktop GUI
./run.sh                   # creates .venv, installs requirements, runs an encode/decode demo (or passes args to app.py)
```

Tests (GUI tests need a display; CI uses `xvfb-run` on Linux, and audio/video
tests use the ffmpeg bundled by `imageio-ffmpeg`):

```bash
pip install pytest pytest-cov
pytest -q                                   # full suite
pytest -q --ignore=tests/test_gui.py        # non-GUI subset, needs no display
docker build --target test -t stego-test . && docker run --rm stego-test   # full suite under Xvfb
```

## Rules

- Files written by earlier releases must keep decoding. `tests/test_format_compat.py` checks fixtures made at 62f27fe; never regenerate them to get a pass.
- Format versions: 1–3 as before, 5 and 6 are encrypted 2 and 3 layouts, 4 is the headerless `lsb-secure` layout in `stego/secure.py`. Position order must not depend on `random.shuffle` or `randrange`.
- GUI code: entry point `gui/main.py`, window `gui/window.py`, one mixin per area in `gui/views/`. Slow work goes through `_background` or `_run_command`.
- The GUI must call the library functions directly (or `sys.executable` with a path relative to `__file__`), never a bare `python3` with a hard-coded directory.
- Lossy outputs destroy LSB data. Always write PNG (or another lossless format) for image stego output, and refuse or warn on JPEG/lossy video output.
- Crypto: AES-GCM with a fresh random salt and nonce per message, PBKDF2-SHA256 ≥ 600k iterations for anything newly written (older versions are read at 200k), header fields bound as AAD. Don't weaken these or add "custom" ciphers.
- Every embed mode needs a round-trip test (embed → extract → identical bytes), a wrong-password test and a capacity-overflow test.
- Don't commit virtualenvs, `pyvenv.cfg`, generated stego files or test outputs (`test_op.jpg`).

## Git workflow

Never push to `gui` directly; branch and open a PR with the test results. `gui` is the default branch and there is no `main`; renaming it to `main` was suggested when `uiuximprov` was merged but has not been done.
