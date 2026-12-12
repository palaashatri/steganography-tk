"""Files written by earlier releases must keep decoding, bit for bit.

The fixtures were produced by the code at commit 62f27fe. Never regenerate them
to make a failing test pass: a failure here means existing user files broke.
"""

import hashlib
import json
from pathlib import Path

import pytest
from PIL import Image

from stego.core import parse_stego_payload
from stego.image import embed_stego_data_in_image, extract_stego_data_from_image

FIXTURES = Path(__file__).parent / "fixtures" / "formats"
DATA = json.loads((FIXTURES / "cases.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", sorted(DATA["cases"]))
def test_old_image_still_decodes(name):
    case = DATA["cases"][name]
    with Image.open(FIXTURES / f"{name}.png") as image:
        envelope = extract_stego_data_from_image(
            image, case["method"], case["prng_key"]
        )
    assert envelope.hex() == case["envelope_hex"]
    plaintext = parse_stego_payload(envelope, case["password"])[1]
    assert plaintext.hex() == DATA["payload_hex"]


@pytest.mark.parametrize("name", sorted(DATA["cases"]))
def test_embedding_the_same_envelope_gives_the_same_pixels(name):
    case = DATA["cases"][name]
    with Image.open(FIXTURES / "cover.png") as cover:
        image = embed_stego_data_in_image(
            cover.convert("RGB"),
            bytes.fromhex(case["envelope_hex"]),
            case["method"],
            case["prng_key"],
        )
    assert hashlib.sha256(image.tobytes()).hexdigest() == case["pixels_sha256"]
