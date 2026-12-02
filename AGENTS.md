# AGENTS.md — steganography-tk

A Python 3 Tkinter desktop app plus CLI for hiding data: LSB steganography in images (key-derived pixel permutation, optional AES-256-GCM encryption with PBKDF2-SHA256 at 200k iterations), and embedding payloads in MP3/MP4 files.

## Current state (2026-12-02) — read before changing anything

The default branch is **`gui`**, and the completion plan in
[`docs/superpowers/plans/2026-10-24-steganography-tool-completion.md`](docs/superpowers/plans/2026-10-24-steganography-tool-completion.md)
is implemented (all tasks checked):

- The modular `stego/` package (`core`, `image`, `audio`, `video`, `pdf`, `utils`, `detect`) and the `gui/` package are merged; `gui.py`, `test.py`, `pyvenv.cfg`, and `stego.py` are gone. The GUI calls the library directly or uses `sys.executable` with a path relative to `__file__`.
- Image and video-frame modes write lossless output only (PNG / FFV1 MKV), enforce exact envelope capacity including header, salt, nonce, and GCM-tag overhead, and reject lossy suffixes. New encrypted payloads use a versioned header authenticated as AES-GCM AAD; version 1 payloads still decode.
- MP3/MP4/audio/video/PDF embedding is labelled **visible metadata storage**, is size-bounded by `MAX_METADATA_STEGO_BYTES` (1,000,000 bytes), and is described as non-steganographic in the UI and README. GIF-frame modes are removed.
- The GUI has a live capacity meter, Tcl drag-and-drop path normalization, a heuristic LSB pair chi-square self-check, and a single cross-platform CI matrix with Xvfb GUI runs and published-release-only Windows/macOS assets.

Local verification (2026-12-02): `pytest -q` → **394 passed**; the single GUI
failure on the Windows dev box is the host Python's missing Tcl
(`init.tcl`), not a code failure. CI runs the GUI tests under Xvfb.

## Commands (on `gui`)

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt   # Pillow, cryptography, mutagen
python3 app.py encode --image cover.png --out stego.png --message "hi" [--password pw]
python3 app.py decode --image stego.png --out secret.txt [--password pw]
python3 app.py mp3-encode|mp3-decode|mp4-encode|mp4-decode ...   # see python3 app.py -h
python3 gui.py            # broken until the path above is fixed
./run.sh                  # creates .venv and runs an encode demo
```

On `uiuximprov`: `pip install -r requirements.txt pytest && pytest -q` (GUI tests need a display; CI uses `xvfb-run` on Linux, and ffmpeg for audio/video).

## Rules

- The GUI must call the library functions directly (or `sys.executable` with a path relative to `__file__`), never a bare `python3` with a hard-coded directory.
- Lossy outputs destroy LSB data. Always write PNG (or another lossless format) for image stego output, and refuse or warn on JPEG/lossy video output.
- Crypto: AES-GCM with a fresh random salt and nonce per message, PBKDF2-SHA256 ≥ 200k iterations, header fields bound as AAD. Don't weaken these or add "custom" ciphers.
- Every embed mode needs a round-trip test (embed → extract → identical bytes), a wrong-password test and a capacity-overflow test.
- Don't commit virtualenvs, `pyvenv.cfg`, generated stego files or test outputs (`test_op.jpg`).

## Git workflow

Never push to `gui`/`main` directly; branch and open a PR with the test results. Consider renaming the default branch to `main` once `uiuximprov` is merged.
