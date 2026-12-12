"""Regression tests for the findings in issues #11-#15, #20, #22 and #29."""

import hashlib
import json

import numpy as np
import pytest
from PIL import Image

import app
from stego import core, secure
from stego.image import (
    MAX_LEGACY_PRNG_CHANNELS,
    decode_from_image,
    encode_into_image,
    load_cover_image,
)


POSITIONS_DIGEST = "294564a98412b9382e999d477e93cd30d3b3d4d45a63d3ab52a4a757ebd4a21d"


def noise(width=96, height=64, seed=3):
    pixels = np.random.default_rng(seed).integers(
        0, 256, (height, width, 3), dtype=np.uint8
    )
    return Image.fromarray(pixels)


def run(*arguments):
    app.main([str(argument) for argument in arguments])


def test_wrong_key_on_a_large_carrier_says_so():
    side = int((MAX_LEGACY_PRNG_CHANNELS / 3) ** 0.5) + 2
    carrier = Image.new("RGB", (side, side))
    with pytest.raises(ValueError, match="key or method is wrong"):
        decode_from_image(carrier, method="lsb-prng", prng_key="wrong")


def test_cover_is_rotated_upright_from_exif(temp_dir):
    exif = Image.Exif()
    exif[274] = 6
    Image.new("RGB", (100, 60)).save(temp_dir / "r.jpg", exif=exif)
    assert load_cover_image(str(temp_dir / "r.jpg")).size == (60, 100)


@pytest.mark.parametrize(
    "method", ["lsb", "lsb-prng", "lsb-match-prng", "lsb-secure"]
)
def test_alpha_survives_every_method(method):
    cover = noise().convert("RGBA")
    alpha = Image.linear_gradient("L").resize(cover.size)
    cover.putalpha(alpha)
    result = encode_into_image(
        cover, b"hi", method=method, password="pw", prng_key="k"
    )
    assert result.getchannel("A").tobytes() == alpha.tobytes()
    plaintext, _ = decode_from_image(
        result.convert("RGB"), method=method, password="pw", prng_key="k"
    )
    assert plaintext == b"hi"


@pytest.mark.parametrize("expires", ["31/12/2020", "next week"])
def test_invalid_expiry_is_rejected_when_encoding(expires):
    with pytest.raises(ValueError, match="Invalid expiry"):
        core.build_stego_payload(b"x", 0, None, False, None, expires)
    with pytest.raises(ValueError, match="Invalid expiry"):
        secure.embed(noise(), b"x", "pw", expires=expires)


def test_date_only_expiry_lasts_through_that_day():
    from datetime import date, timedelta

    core.check_expiration({"expires": date.today().isoformat()})
    with pytest.raises(ValueError, match="expired"):
        core.check_expiration(
            {"expires": (date.today() - timedelta(days=1)).isoformat()}
        )


@pytest.mark.parametrize(
    ("command", "flag", "name"),
    [
        ("pdf-decode", "--pdf", "bad.pdf"),
        ("audio-decode", "--audio", "bad.flac"),
    ],
)
def test_damaged_carrier_gives_a_message_not_a_traceback(
    temp_dir, capsys, command, flag, name
):
    (temp_dir / name).write_text("nope")
    with pytest.raises(SystemExit) as exit_info:
        run(command, flag, temp_dir / name, "--out", temp_dir / "o.bin")
    assert exit_info.value.code == 2
    assert "damaged or not the expected type" in capsys.readouterr().err


def test_secure_round_trip_has_no_readable_header():
    payload = bytes(range(256))
    result = secure.embed(noise(), payload, "pw", compress=True)
    assert secure.extract(result, "pw") == (payload, None)
    lsbs = np.frombuffer(result.tobytes(), dtype=np.uint8) & 1
    assert b"STG1" not in np.packbits(lsbs).tobytes()


def test_secure_wrong_password_and_tampering_fail():
    result = secure.embed(noise(), b"payload", "right")
    with pytest.raises(ValueError, match="Password is incorrect"):
        secure.extract(result, "wrong")
    pixels = np.array(result)
    pixels.reshape(-1)[0] ^= 1  # part of the salt
    with pytest.raises(ValueError, match="Password is incorrect"):
        secure.extract(Image.fromarray(pixels), "right")


def test_secure_capacity_is_exact():
    carrier = noise(32, 16)
    limit = secure.capacity_bytes(carrier)
    result = secure.embed(carrier, b"x" * limit, "pw")
    assert secure.extract(result, "pw")[0] == b"x" * limit
    with pytest.raises(ValueError, match="Payload too large"):
        secure.embed(carrier, b"x" * (limit + 1), "pw")


def test_secure_format_is_stable():
    """Positions must not drift between releases."""
    positions = secure._positions(100_000, bytes(range(32)), 20_000)
    digest = hashlib.sha256(positions.astype("<i8").tobytes()).hexdigest()
    assert digest == POSITIONS_DIGEST


def test_secure_v4_fixture_still_decodes():
    """A saved lsb-secure image must stay readable whatever the encoder does."""
    from pathlib import Path

    fixture = Path(__file__).parent / "fixtures" / "formats" / "v4-secure.png"
    with Image.open(fixture) as image:
        payload, metadata = secure.extract(image.convert("RGB"), "fixture-pass")
    assert payload == b"fixed v4 payload"
    assert metadata == {
        "comment": "fixture comment",
        "expires": "",
        "filename": "note.txt",
    }


def test_secure_positions_are_distinct_and_prefix_stable():
    everything = secure._positions(5000, bytes(32), 5000 - 128)
    assert sorted(everything) == list(range(128, 5000))
    assert (secure._positions(5000, bytes(32), 176) == everything[:176]).all()


def test_cli_with_password_defaults_to_secure_and_detects_it(temp_dir):
    noise().save(temp_dir / "cover.png")
    secret = temp_dir / "report.csv"
    secret.write_bytes(b"a,b\n1,2\n")
    run(
        "encode", "--image", temp_dir / "cover.png", "--out", temp_dir / "s.png",
        "--in-file", secret, "--password", "pw",
    )  # fmt: skip
    run(
        "decode", "--image", temp_dir / "s.png", "--out", temp_dir / "out.bin",
        "--password", "pw", "--metadata-out", temp_dir / "meta.json",
    )  # fmt: skip
    assert (temp_dir / "out.bin").read_bytes() == secret.read_bytes()
    assert json.loads((temp_dir / "meta.json").read_text())["filename"] == "report.csv"


def test_no_filename_option_leaves_the_name_out(temp_dir):
    noise().save(temp_dir / "cover.png")
    (temp_dir / "private-name.txt").write_text("x")
    run(
        "encode", "--image", temp_dir / "cover.png", "--out", temp_dir / "s.png",
        "--in-file", temp_dir / "private-name.txt", "--no-filename",
    )  # fmt: skip
    with Image.open(temp_dir / "s.png") as image:
        assert decode_from_image(image) == (b"x", None)


@pytest.mark.parametrize("method", ["lsb", "lsb-secure"])
def test_filename_is_dropped_rather_than_overflowing(method):
    carrier = noise(32, 32)
    overhead = secure.OVERHEAD_BYTES if method == "lsb-secure" else 12
    payload = b"x" * (32 * 32 * 3 // 8 - overhead)
    result = encode_into_image(
        carrier,
        payload,
        method=method,
        password="pw" if method == "lsb-secure" else None,
        filename="long-file-name.bin",
    )
    assert decode_from_image(result, method=method, password="pw") == (payload, None)


@pytest.mark.parametrize(
    ("stored", "expected"),
    [
        ("../../etc/passwd", "passwd"),
        ("C:\\Windows\\evil.exe", "evil.exe"),
        ("..", None),
        ("a\x00b\n.txt", "ab.txt"),
        ("CON.txt", "_CON.txt"),
        (42, None),
    ],
)
def test_stored_filenames_are_untrusted(stored, expected):
    assert core.safe_filename(stored) == expected


def test_new_encrypted_envelopes_use_the_higher_cost():
    envelope = core.build_stego_payload(b"x", 0, "pw", False, None, None)[0]
    assert envelope[4] == core.ENCRYPTED_VERSION
    assert core.kdf_iterations(envelope[4]) == 600_000
    assert core.parse_stego_payload(envelope, "pw")[1] == b"x"
    plain = core.build_stego_payload(b"x", 0, None, False, None, None)[0]
    assert plain[4] == core.VERSION  # older releases can still read these


def test_metadata_out_cannot_replace_the_carrier_or_the_payload(temp_dir):
    noise().save(temp_dir / "cover.png")
    run(
        "encode", "--image", temp_dir / "cover.png", "--out", temp_dir / "s.png",
        "--message", "hello",
    )  # fmt: skip
    carrier = (temp_dir / "s.png").read_bytes()
    with pytest.raises(SystemExit):
        run(
            "decode", "--image", temp_dir / "s.png", "--out", temp_dir / "p.bin",
            "--metadata-out", temp_dir / "s.png",
        )  # fmt: skip
    assert (temp_dir / "s.png").read_bytes() == carrier
    with pytest.raises(SystemExit):
        run(
            "decode", "--image", temp_dir / "s.png", "--out", temp_dir / "p.bin",
            "--metadata-out", temp_dir / "p.bin",
        )  # fmt: skip
    assert not (temp_dir / "p.bin").exists()


def test_safe_filename_checks_reserved_names_after_truncating():
    name = core.safe_filename("x" * 10 + "CON." + "y" * 196)
    assert name is not None and len(name) <= 200
    assert core.safe_filename(name) == name
    assert core.safe_filename("CON.txt") == "_CON.txt"
    assert core.safe_filename("y" * 300) == "y" * 199


def test_file_name_never_lowers_the_decompression_read_bound():
    metadata = core.build_metadata("note", None, "secret.bin")
    plain = core.build_metadata("note", None)
    assert core.max_input_payload_bytes(
        compress=True, metadata=metadata
    ) == core.max_input_payload_bytes(compress=True, metadata=plain)


def test_file_name_is_dropped_when_it_would_exceed_the_decompression_limit(
    monkeypatch,
):
    monkeypatch.setattr(core, "MAX_DECOMPRESSED_PAYLOAD_BYTES", 1000)
    payload = b"a" * 990  # fits on its own, but not with a name
    stego, *_ = core.build_stego_payload(
        payload, 0, None, True, None, None, filename="secret.bin"
    )
    _flags, plaintext, metadata = core.parse_stego_payload(stego, None)
    assert plaintext == payload
    assert not metadata or "filename" not in metadata


def test_alias_check_looks_only_at_input_path_options(tmp_path, monkeypatch):
    from gui.views.actions import _alias_of_input

    existing = tmp_path / "result.png"
    existing.write_bytes(b"x")
    monkeypatch.chdir(tmp_path)
    # A message that happens to spell the output name is not an input file.
    literal = ["stego", "encode", "--message", "result.png", "--out", "result.png"]
    assert _alias_of_input(literal, 4, existing) is None
    # A real carrier or payload that would be replaced still is.
    carrier = ["stego", "encode", "--image", "result.png", "--out", "result.png"]
    assert _alias_of_input(carrier, 4, existing) == "result.png"


def test_save_as_confirmation_covers_one_extraction(tmp_path, monkeypatch):
    from gui.views import actions

    target = tmp_path / "out.bin"
    target.write_bytes(b"old")
    asked = []
    monkeypatch.setattr(
        actions.messagebox, "askyesno", lambda *a, **k: asked.append(a) or True
    )

    class Stub:
        _confirmed_outputs = {str(target)}

    assert actions.ActionsMixin._confirm_replace(Stub(), str(target)) is True
    assert not asked
    # The second extraction to the same path has to ask again.
    assert actions.ActionsMixin._confirm_replace(Stub(), str(target)) is True
    assert len(asked) == 1


def test_secure_encode_drops_file_name_before_the_decompression_bound(monkeypatch):
    from PIL import Image

    from stego import image as image_module

    seen = {}

    def fake_embed(rgb, payload, password, **kwargs):
        seen["metadata"] = kwargs.get("metadata")
        return rgb

    monkeypatch.setattr(image_module.secure, "embed", fake_embed)
    monkeypatch.setattr(image_module, "MAX_DECOMPRESSED_PAYLOAD_BYTES", 100)
    cover = Image.new("RGB", (64, 64))
    image_module.encode_into_image(
        cover,
        b"a" * 95,
        method="lsb-secure",
        password="pw",
        compress=True,
        filename="report.txt",
    )
    assert not seen["metadata"] or "filename" not in seen["metadata"]
