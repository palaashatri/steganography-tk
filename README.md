# Steganography Tool

A Python 3 Tkinter desktop app plus CLI for hiding data: image and video-frame LSB steganography (password- or key-derived pixel permutation, optional AES-256-GCM encryption), and payload embedding in audio, video and PDF containers (visible metadata storage, which does **not** conceal the data).

![Hide Data](docs/screenshots/hide-data.png)

![Reveal Data](docs/screenshots/reveal-data.png)

More in the [GUI screenshot gallery](docs/screenshots/README.md).

## Features

- **Image LSB steganography** (`encode` / `decode`): stores bytes in pixel least-significant bits and always writes lossless PNG output. `lsb-secure` (default with a password) derives positions and keys from the password; `lsb` (default without one) uses a readable header; `lsb-prng` / `lsb-match-prng` take positions from a separate `--prng-key`.
- **Video-frame LSB steganography** (`video-frame-encode` / `video-frame-decode`): embeds in a chosen frame and writes a lossless MKV, copying the source audio streams.
- **Encryption**: AES-GCM with a fresh salt and nonce, PBKDF2-SHA256 at 600,000 iterations; optional filename storage and `--expires` dates.
- **Visible metadata modes** for audio, video and PDF carriers (`audio-*`, `video-*`, `pdf-*`): the payload lives in tags, MP4 atoms or PDF document metadata, capped at 1,000,000 bytes per envelope and detectable by design.
- **Desktop GUI**: live capacity meter, drag-and-drop, batch operations, analysis tools, history, and light/dark appearance.
- **Analysis tools** (LSB pair chi-square self-check), QR code support and more via `python app.py --help`.

## Requirements

- Python 3
- Dependencies from `requirements.txt` (Pillow, cryptography, mutagen, pypdf, qrcode, imageio, imageio-ffmpeg, tkinterdnd2, numpy)

## Install

```bash
git clone https://github.com/palaashatri/steganography-tk.git
cd steganography-tk
python -m pip install -r requirements.txt
```

## Run

Desktop GUI:

```bash
python gui/main.py
```

CLI help:

```bash
python app.py --help
```

On Unix-like systems, `./run.sh` creates the local environment and runs a temporary PNG round-trip demo; pass CLI arguments to use it as a convenience launcher.

## Usage

Image LSB embedding writes a PNG carrier:

```bash
python app.py encode --image cover.png --out stego.png --in-file secret.bin
python app.py decode --image stego.png --out recovered.bin
```

For encryption, avoid putting passwords in `--password` (command arguments can appear in process listings and shell history); `--credentials-stdin` reads a JSON object from standard input instead.

Visible metadata commands store data anyone can list from the carrier's tags or document properties:

```bash
python app.py audio-encode --audio input.flac --out output.flac --in-file secret.bin
python app.py video-encode --video input.mkv --out output.mkv --message "Visible metadata payload"
python app.py pdf-encode --pdf input.pdf --out output.pdf --in-file secret.bin
```

Video-frame LSB mode:

```bash
python app.py video-frame-encode --video input.mkv --out stego.mkv --frame 0 --in-file secret.bin
python app.py video-frame-decode --video stego.mkv --frame 0 --out recovered.bin
```

## License

MIT. See [LICENSE](LICENSE).
