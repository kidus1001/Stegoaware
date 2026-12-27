import numpy as np
import pytest
from PIL import Image

import hiding


@pytest.fixture
def cover(tmp_path):
    pixels = np.random.default_rng(1).integers(0, 256, (120, 160, 3), np.uint8)
    path = tmp_path / "cover.png"
    Image.fromarray(pixels).save(path)
    return path


@pytest.mark.parametrize("message", ["", "hi", "ሰላም, secret! 🔐", "x" * 5000])
@pytest.mark.parametrize("pad_to", [0, 2048, hiding.DEFAULT_PAD_TO])
def test_round_trip(cover, message, pad_to):
    assert hiding.extract(hiding.hide(cover, message, "k", pad_to=pad_to),
                          "k") == message


def test_exact_capacity_fits_and_one_more_does_not(cover):
    room = hiding.capacity(cover)
    message = "a" * room
    assert hiding.extract(hiding.hide(cover, message, "k"), "k") == message
    with pytest.raises(ValueError):
        hiding.hide(cover, message + "a", "k")


def test_wrong_key_and_clean_image_raise(cover):
    hidden = hiding.hide(cover, "secret", "right")
    with pytest.raises(hiding.ExtractError):
        hiding.extract(hidden, "wrong")
    with pytest.raises(hiding.ExtractError):
        hiding.extract(cover, "right")


def test_original_untouched_and_change_is_one_level(cover):
    before = cover.read_bytes()
    hidden = hiding.hide(cover, "secret", "k")
    assert cover.read_bytes() == before
    a = np.asarray(Image.open(cover)).astype(int)
    b = np.asarray(Image.open(hidden)).astype(int)
    assert abs(a - b).max() == 1


def test_transparent_image_works(tmp_path):
    path = tmp_path / "alpha.png"
    Image.new("RGBA", (200, 200), (10, 20, 30, 0)).save(path)
    assert hiding.extract(hiding.hide(path, "hello", "k"), "k") == "hello"
