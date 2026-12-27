"""Task 2: hiding tool. AES-encrypt a message and hide it in an image's LSBs.

Layout written into the least significant bits, starting at the first pixel:

    salt (16) | masked length (4) | nonce (12) | AES-256-GCM ciphertext + tag

The salt is random and the length is masked with a key-derived value, so no
part of the hidden data has a recognisable signature.
"""
import os
import struct
from pathlib import Path

import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from PIL import Image

SALT, LENGTH, NONCE, TAG = 16, 4, 12, 16
OVERHEAD = SALT + LENGTH + NONCE + TAG + 4  # + 4: real message length
# Messages are padded to this many hidden bytes so the amount of hidden data
# does not reveal how long the message is. See "Limits" in the README: this
# also makes short messages easier to detect than an unpadded message.
DEFAULT_PAD_TO = 8192


class ExtractError(ValueError):
    """No message could be recovered (wrong key, or nothing hidden)."""


def _derive(key: str, salt: bytes) -> tuple[bytes, int]:
    """Stretch the passphrase into an AES-256 key and a mask for the length."""
    raw = Scrypt(salt=salt, length=36, n=2**14, r=8, p=1).derive(key.encode())
    return raw[:32], struct.unpack(">I", raw[32:])[0]


def capacity(image_path) -> int:
    """Longest message, in UTF-8 bytes, that fits in the image."""
    with Image.open(image_path) as im:
        return max(0, im.width * im.height * 3 // 8 - OVERHEAD)


def hide(image_path, message: str, key: str, out_path=None,
         pad_to: int = DEFAULT_PAD_TO) -> str:
    """Hide `message` in a copy of the image; return the new PNG's path.

    pad_to is the minimum number of hidden bytes; 0 turns padding off.
    """
    if not key:
        raise ValueError("a key is required")
    image_path = Path(image_path)
    out_path = Path(out_path) if out_path else image_path.with_name(
        image_path.stem + "_hidden.png")
    with Image.open(image_path) as im:
        pixels = np.array(im.convert("RGB"))
    flat = pixels.reshape(-1)
    room = flat.size // 8

    data = message.encode()
    if len(data) + OVERHEAD > room:
        raise ValueError(f"message is {len(data)} bytes but this image only "
                         f"holds {max(0, room - OVERHEAD)}")
    total = max(len(data) + OVERHEAD, min(pad_to, room))
    plain = struct.pack(">I", len(data)) + data
    plain += bytes(total - OVERHEAD - len(data))

    salt, nonce = os.urandom(SALT), os.urandom(NONCE)
    aes_key, mask = _derive(key, salt)
    cipher = AESGCM(aes_key).encrypt(nonce, plain, salt)
    payload = salt + struct.pack(">I", len(cipher) ^ mask) + nonce + cipher

    bits = np.unpackbits(np.frombuffer(payload, np.uint8))
    flat[:bits.size] = (flat[:bits.size] & 0xFE) | bits
    Image.fromarray(pixels).save(out_path, "PNG")
    return str(out_path)


def extract(image_path, key: str) -> str:
    """Recover the hidden message, or raise ExtractError."""
    with Image.open(image_path) as im:
        flat = np.array(im.convert("RGB")).reshape(-1)

    def read(start: int, count: int) -> bytes:
        return np.packbits(flat[start * 8:(start + count) * 8] & 1).tobytes()

    head = SALT + LENGTH + NONCE
    if flat.size // 8 < OVERHEAD:
        raise ExtractError("image is too small to hold a message")
    salt = read(0, SALT)
    aes_key, mask = _derive(key, salt)
    size = struct.unpack(">I", read(SALT, LENGTH))[0] ^ mask
    if not TAG + 4 <= size <= flat.size // 8 - head:
        raise ExtractError("wrong key, or no hidden message")
    try:
        plain = AESGCM(aes_key).decrypt(
            read(SALT + LENGTH, NONCE), read(head, size), salt)
    except InvalidTag:
        raise ExtractError("wrong key, or no hidden message") from None
    length = struct.unpack(">I", plain[:4])[0]
    return plain[4:4 + length].decode()
