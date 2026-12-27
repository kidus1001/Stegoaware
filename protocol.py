"""Wire format shared by the chat apps and the firewall.

Each message is a 4-byte length, then a JSON object. Images travel inside the
JSON as base64 in the "data" field.
"""
import json
import struct

HOST, PORT = "127.0.0.1", 5050
MAX_MESSAGE = 32 * 1024 * 1024


def send(sock, message: dict) -> None:
    body = json.dumps(message).encode()
    if len(body) > MAX_MESSAGE:
        raise ValueError("message is too large to send")
    sock.sendall(struct.pack(">I", len(body)) + body)


def _read_exact(sock, count: int) -> bytes | None:
    chunks = bytearray()
    while len(chunks) < count:
        chunk = sock.recv(min(65536, count - len(chunks)))
        if not chunk:
            return None
        chunks += chunk
    return bytes(chunks)


def receive(sock) -> dict | None:
    """Return the next message, or None when the other side has closed."""
    head = _read_exact(sock, 4)
    if head is None:
        return None
    size = struct.unpack(">I", head)[0]
    if size > MAX_MESSAGE:
        raise ValueError("incoming message is too large")
    body = _read_exact(sock, size)
    if body is None:
        return None
    message = json.loads(body)
    if not isinstance(message, dict):
        raise ValueError("message must be a JSON object")
    return message
