# Steganography Tool

[![Tests](https://github.com/palaashatri/steganography-tk/actions/workflows/ci-cd.yml/badge.svg)](https://github.com/palaashatri/steganography-tk/actions/workflows/ci-cd.yml)

This project provides image and video-frame LSB steganography plus a desktop GUI. The `audio-*`, `video-encode`/`video-decode`, and `pdf-*` commands store payloads in ordinary container metadata; those commands do **not** conceal that data and should not be described as steganography.

## What each mode does

### Image LSB mode

The `encode` and `decode` commands store bytes in image pixel least-significant bits. Output is always PNG so those bits survive saving; JPEG and GIF are not supported as output. The cover is rotated upright according to its EXIF orientation, and transparency is kept.

| Method | Chosen when | What it does |
| --- | --- | --- |
| `lsb-secure` | default with a password | Positions and keys come from the password. There is no readable header. |
| `lsb` | default without a password | Sequential bits with a readable `STG1` header. |
| `lsb-prng`, `lsb-match-prng` | named with `--method` | Positions come from a separate `--prng-key`; the header is readable by anyone who has that key. |

`decode` detects `lsb` and `lsb-secure` on its own; name the PRNG methods explicitly. `lsb-secure` removes the signature a scanner could search for, but it does not make the pixel changes statistically undetectable.

Encryption is AES-GCM with a fresh salt and PBKDF2-SHA256 at 600,000 iterations. When a payload comes from a file, its name is stored with it (inside the encryption when there is a password) unless you pass `--no-filename`; it is left out automatically if there is no room. `--expires` takes `YYYY-MM-DD` (valid through that day) or an ISO date and time. Expiry is a courtesy that this tool honours, not a security control.

When compression is enabled, plaintext plus metadata is limited to 64 MiB, and decoding enforces the same expansion limit.

#### Compatibility

This release reads everything earlier releases wrote. Earlier releases cannot read what this one writes **with a password** (`lsb-secure` images, and version 5 and 6 envelopes), or a key vault after it has been saved again. Unencrypted output stays readable by them. Version 1 and 2 PRNG images are decodable up to 33,554,432 channel positions.

### Video-frame LSB mode

`video-frame-encode` and `video-frame-decode` store bytes in the selected frame's pixel least-significant bits. Write to a lossless MKV output so the embedded bits survive encoding; lossy video output is not supported. Source audio streams are copied to the output. Unlike `video-encode`/`video-decode`, this mode changes frame pixels rather than adding visible metadata.

### Visible metadata modes

Metadata is visible to tag and document inspection tools. Encryption protects the payload contents when a password is supplied, but the tag, comment, or PDF field remains present and detectable. Each metadata mode accepts a serialized envelope of at most **1,000,000 bytes**. The limit is checked before the carrier output is written; base64 storage adds overhead to the final container size.

| Command | Supported carrier extensions | Metadata location |
| --- | --- | --- |
| `audio-encode` / `audio-decode` | `.mp3`, `.mp4`, `.m4a`, `.m4b`, `.m4p`, `.m4v`, `.mov`, `.wav`, `.flac`, `.ogg`, `.opus`, `.aac` | MP3 APIC frame, MP4-family atom, or audio metadata tag |
| `video-encode` / `video-decode` | `.mp4`, `.m4a`, `.m4b`, `.m4p`, `.m4v`, `.mov`, `.mkv`, `.avi`, `.webm` | MP4-family atom or visible container comment |
| `pdf-encode` / `pdf-decode` | `.pdf` | PDF document metadata field |

MP3 and MP4-family metadata modes also accept image attachments; MP4-family video metadata supports `--image` and `--mp3` attachments. Attachments are stored as their original file bytes in new envelopes. Existing version 1 pixel-based image attachments remain decodable where their dimensions are present.

## Installation

```bash
git clone https://github.com/palaashatri/steganography-tk.git
cd steganography-tk
python -m pip install -r requirements.txt
```

Run the GUI with:

```bash
python gui/main.py
```

Leave the output field empty on a Reveal tab to see the decoded text in the window. Text longer than 256 KiB, and binary data, is not shown there; use **Save As…** on the result panel instead.

On Unix-like systems, `./run.sh` creates the local environment and runs a temporary PNG round-trip demo. Pass CLI arguments to use the script as a convenience launcher.

## GUI screenshots

The [GUI screenshot gallery](docs/screenshots/README.md) shows the menu bar and every tab.

![Image LSB encoding form](docs/screenshots/hide-data.png)

## CLI examples

Image LSB embedding writes a PNG carrier:

```bash
python app.py encode --image cover.png --out stego.png --in-file secret.bin
python app.py decode --image stego.png --out recovered.bin
```

For encryption, avoid putting passwords in `--password`: command arguments can appear in process listings and shell history. `--credentials-stdin` reads a JSON object from standard input. This example prompts for the password without placing it in the command line:

```bash
python -c 'import getpass, json, sys; json.dump({"password": getpass.getpass("Password: ")}, sys.stdout)' | python app.py encode --image cover.png --out stego.png --in-file secret.bin --credentials-stdin
```

The following commands store **visible metadata**. Anyone who lists the carrier tags or document properties can see that a payload was stored.

```bash
# Audio tags or metadata
python app.py audio-encode --audio input.flac --out output.flac --in-file secret.bin
python app.py audio-decode --audio output.flac --out recovered.bin

# Video container comment or metadata
python app.py video-encode --video input.mkv --out output.mkv --message "Visible metadata payload"
python app.py video-decode --video output.mkv --out recovered.bin

# PDF document metadata
python app.py pdf-encode --pdf input.pdf --out output.pdf --in-file secret.bin
python app.py pdf-decode --pdf output.pdf --out recovered.bin
```

Video-frame LSB mode embeds in one chosen frame and writes a lossless MKV:

```bash
python app.py video-frame-encode --video input.mkv --out stego.mkv --frame 0 --in-file secret.bin
python app.py video-frame-decode --video stego.mkv --frame 0 --out recovered.bin
```

For MP3 or MP4-family carriers, `audio-encode` accepts `--image` to store an image file. For MP4-family carriers, `video-encode` accepts `--image` or `--mp3`. Those options preserve the attached file bytes inside the envelope; they do not embed image pixels in a video or audio stream.

Use `python app.py --help` or a command's `--help` for all options. Metadata encode help states the visibility and 1,000,000-byte envelope limit.

## Verification

Run tests locally with:

```bash
python -m pip install pytest pytest-cov
pytest -q
```

Audio and video test fixtures use the FFmpeg binary bundled by `imageio-ffmpeg`; you do not need a separate system FFmpeg installation to run the tests.

Run the Docker test image with:

```bash
docker build --target test -t stego-test .
docker run --rm stego-test
```

The [CI workflow](https://github.com/palaashatri/steganography-tk/actions/workflows/ci-cd.yml) runs source tests on Linux, macOS, and Windows, and builds and runs the Docker test image. The Docker verification commands above use the same test suite. [Windows, macOS and Linux downloadable packages are attached to published GitHub releases](https://github.com/palaashatri/steganography-tk/releases); this repository does not publish a release as part of normal branch verification.

## Project structure

```text
steganography-tk/
├── app.py              # CLI interface
├── stego/              # Core, image, audio, video, PDF, and utility operations
├── gui/                # Tkinter interface
├── tests/              # Automated tests
├── Dockerfile          # Containerized verification and build stages
└── .github/workflows/  # CI and release packaging
```

## License

MIT License. See [LICENSE](LICENSE).

## Branding

The app icon (violet image stack with a gold key) lives in [`assets/brand`](assets/brand). `gui/branding.py` applies it as the window icon on every platform (ICO + AppUserModelID on Windows, multi-size PNG `iconphoto` on Linux, Dock icon and menu-bar app name on macOS), so the default Python icon is never shown. The UI colours (violet `#9D66F0`/`#1B1233`, gold `#F5B83D`) come from the logo palette.
