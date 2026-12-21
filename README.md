# Steganography Tool

![Image LSB encoding form](docs/screenshots/hide-data.png)

## Build / Run / Install

Install the dependencies:

```bash
python -m pip install -r requirements.txt
```

Run the desktop GUI:

```bash
python gui/main.py
```

Run the CLI (`python app.py --help` lists every command and option):

```bash
python app.py encode --image cover.png --out stego.png --in-file secret.bin
python app.py decode --image stego.png --out recovered.bin
```

On Unix-like systems, `./run.sh` creates the local environment and runs a temporary PNG round-trip demo. Pass CLI arguments to use the script as a convenience launcher.

## License

MIT. See [LICENSE](LICENSE).
