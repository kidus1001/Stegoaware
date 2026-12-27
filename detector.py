"""Task 4: detector. Scores a PNG from 0 (clean) to 1 (hidden data).

Two checks:
  appended_data   bytes after the PNG's end marker (IEND)
  lsb_chi_square  LSB embedding makes the values 2k and 2k+1 equally common

A chi-square test on its own also fires on smooth clean photos, where all
neighbouring values are about equally common. So the same test is repeated on
the shifted pairs (2k+1, 2k+2), which embedding does not even out. Only an
image with even LSB pairs AND uneven shifted pairs looks tampered with.
"""
import io
import struct
import warnings
from pathlib import Path

import numpy as np
from PIL import Image

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_PIXELS = 25_000_000
# Embedding usually starts at the first pixel, so test growing prefixes: a
# short message is diluted when the whole image is tested at once.
WINDOWS = [4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288]
REPORT_AT = 0.5  # LSB score from which the reason is named


def scan(image) -> dict:
    """Scan a PNG, given as a path or as bytes: {"score", "reasons"}.

    Anything that cannot be inspected scores 1.0, so the firewall blocks it.
    """
    data = image if isinstance(image, bytes) else Path(image).read_bytes()
    if not data.startswith(PNG_SIGNATURE):
        return {"score": 1.0, "reasons": ["not_png"]}
    extra = appended_bytes(data)
    if extra is None:
        return {"score": 1.0, "reasons": ["unreadable_image"]}
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data), formats=["PNG"]) as im:
                if im.width * im.height > MAX_PIXELS:
                    return {"score": 1.0, "reasons": ["image_too_large"]}
                mode = "L" if im.mode in ("L", "LA") else "RGB"
                values = np.asarray(im.convert(mode)).reshape(-1)
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError):
        return {"score": 1.0, "reasons": ["unreadable_image"]}

    score, reasons = lsb_score(values), []
    if score >= REPORT_AT:
        reasons.append("lsb_chi_square")
    if extra:
        score = max(score, 0.95)
        reasons.append("appended_data")
    return {"score": round(score, 2), "reasons": reasons}


def appended_bytes(data: bytes) -> int | None:
    """Count the bytes after IEND; None if the PNG structure is broken."""
    position = len(PNG_SIGNATURE)
    while position + 12 <= len(data):
        size, kind = struct.unpack(">I4s", data[position:position + 8])
        position += 12 + size  # length, type, data, checksum
        if kind == b"IEND":
            return len(data) - position if position <= len(data) else None
    return None


def chi_square(histogram, first: int) -> float | None:
    """How uneven the pairs (first, first+1), (first+2, first+3)... are.

    Returned in standard deviations from the value expected for even pairs:
    about 0 means even, large means uneven.
    """
    end = 256 - first
    a = histogram[first:end:2].astype(float)
    b = histogram[first + 1:end + 1:2].astype(float)[:a.size]
    a = a[:b.size]
    used = a + b >= 10
    pairs = int(used.sum())
    if not pairs:
        return None
    a, b = a[used], b[used]
    statistic = float(((a - b) ** 2 / (a + b)).sum())
    return (statistic - pairs) / (2 * pairs) ** 0.5


def lsb_score(values) -> float:
    best = 0.0
    for size in [w for w in WINDOWS if w < values.size] + [values.size]:
        histogram = np.bincount(values[:size], minlength=256)
        lsb, control = chi_square(histogram, 0), chi_square(histogram, 1)
        if lsb is None or control is None:
            continue
        even = 1 / (1 + (max(lsb, 0) / 4) ** 2)  # 1 when LSB pairs are even
        uneven = max(control, 0) / (max(control, 0) + 5)  # 1 when shifted aren't
        best = max(best, even * uneven)
    return best
