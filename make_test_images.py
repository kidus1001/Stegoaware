"""Task 2: build the test set in test_images/ (50 clean, 50 with hidden data).

    python make_test_images.py

Photos come from picsum.photos (free Unsplash photos). The clean and the
hidden sets use different photos, and none of them were used to tune the
detector. 40 of the hidden images use LSB embedding and 10 have data appended
after the end of the PNG.
"""
import io
import os
import random
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PIL import Image

from hiding import hide

FOLDER = Path(__file__).resolve().parent / "test_images"
SIZE = (512, 384)
CLEAN, LSB, APPENDED = 50, 40, 10
KEY = "cs431"
FIRST_ID, LAST_ID = 400, 560  # the detector was tuned on IDs below 300
SENTENCES = [
    "Meet me at the library at six.",
    "The exam answers are in the blue folder.",
    "Server password: correct-horse-battery-staple.",
    "Transfer the customer list tonight, before the audit starts.",
    "The new design is finished. Do not tell anyone outside the team.",
]


def fetch(photo_id: int):
    """Return (id, image), or None if that photo does not exist."""
    url = f"https://picsum.photos/id/{photo_id}/{SIZE[0]}/{SIZE[1]}.jpg"
    request = urllib.request.Request(url, headers={"User-Agent": "python"})
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:
            return photo_id, Image.open(io.BytesIO(reply.read())).convert("RGB")
    except OSError:
        return None


def main():
    needed = CLEAN + LSB + APPENDED
    with ThreadPoolExecutor(8) as pool:
        photos = [p for p in pool.map(fetch, range(FIRST_ID, LAST_ID)) if p]
    if len(photos) < needed:
        raise SystemExit(f"only {len(photos)} of {needed} photos downloaded; "
                         "check the connection and run this again")

    rng = random.Random(431)
    rng.shuffle(photos)
    clean, hidden = FOLDER / "clean", FOLDER / "hidden"
    for folder in (clean, hidden):
        folder.mkdir(parents=True, exist_ok=True)
        for old in folder.glob("photo_*.png"):
            old.unlink()

    for index, (photo_id, image) in enumerate(photos[:needed]):
        if index < CLEAN:
            image.save(clean / f"photo_{photo_id}.png")
        elif index < CLEAN + LSB:
            path = hidden / f"photo_{photo_id}_lsb.png"
            image.save(path)
            secret = " ".join(rng.choices(SENTENCES, k=rng.randint(1, 20)))
            hide(path, secret, KEY, path)
        else:
            path = hidden / f"photo_{photo_id}_appended.png"
            image.save(path)
            with open(path, "ab") as out:
                out.write(os.urandom(rng.randint(40, 2000)))
    print(f"{CLEAN} clean and {LSB + APPENDED} hidden images in {FOLDER}")


if __name__ == "__main__":
    main()
