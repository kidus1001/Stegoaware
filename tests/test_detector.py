import io

import numpy as np
import pytest
from PIL import Image

import hiding
from detector import scan


def png(pixels) -> bytes:
    out = io.BytesIO()
    Image.fromarray(pixels.astype(np.uint8)).save(out, "PNG")
    return out.getvalue()


def test_flat_image_is_clean_until_a_message_is_hidden(tmp_path):
    path = tmp_path / "flat.png"
    path.write_bytes(png(np.full((200, 200, 3), 90)))
    assert scan(path) == {"score": 0.0, "reasons": []} or \
        scan(path)["score"] < 0.1
    result = scan(hiding.hide(path, "secret", "k"))
    assert result["score"] >= 0.5
    assert result["reasons"] == ["lsb_chi_square"]


def test_smooth_noise_is_not_blocked():
    # Even LSB pairs, but the shifted pairs are just as even.
    noise = np.random.default_rng(0).integers(0, 256, (300, 300, 3))
    assert scan(png(noise))["score"] < 0.5


def test_black_and_white_image_is_clean():
    dots = np.random.default_rng(0).integers(0, 2, (300, 300)) * 255
    assert scan(png(dots))["score"] < 0.1


def test_one_appended_byte_is_found():
    result = scan(png(np.full((50, 50, 3), 90)) + b"x")
    assert result == {"score": 0.95, "reasons": ["appended_data"]}


@pytest.mark.parametrize("data", [
    b"", b"\x89PNG\r\n\x1a\n", b"GIF89a....",
    png(np.full((50, 50, 3), 90))[:-20],
    png(np.random.default_rng(0).integers(0, 256, (50, 50, 3)))[:900],
])
def test_uninspectable_data_scores_one(data):
    assert scan(data)["score"] == 1.0


def test_corrupt_pixels_score_one():
    data = bytearray(png(np.random.default_rng(0).integers(0, 256, (50, 50, 3))))
    data[100:200] = bytes(100)
    assert scan(bytes(data))["score"] == 1.0
