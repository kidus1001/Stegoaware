import base64
import io
import re
import socket

import numpy as np
import pytest
from PIL import Image

import hiding
import protocol
from firewall import Firewall, clean_name, decide, format_line, parse_line


def cover_png(path):
    """A clean image whose brightness histogram has the gaps of real photos."""
    rng = np.random.default_rng(3)
    pixels = rng.normal(120, 40, (300, 400, 3)).clip(0, 255).astype(np.uint8)
    pixels = (pixels // 3 * 3).astype(np.uint8)
    Image.fromarray(pixels).save(path)
    return path


class User:
    def __init__(self, port, name):
        self.sock = socket.create_connection(("127.0.0.1", port), 5)
        self.sock.settimeout(5)
        protocol.send(self.sock, {"type": "hello", "name": name})
        self.hello = self.read()

    def read(self):
        return protocol.receive(self.sock)

    def nothing_arrives(self):
        self.sock.settimeout(0.3)
        try:
            return self.read() is None
        except TimeoutError:
            return True
        finally:
            self.sock.settimeout(5)

    def send_image(self, path, to="bob", name=None):
        data = base64.b64encode(path.read_bytes()).decode()
        protocol.send(self.sock, {"type": "image", "to": to, "data": data,
                                  "file": name or path.name})
        return self.read()


@pytest.fixture
def net(tmp_path):
    firewall = Firewall(port=0, log_dir=tmp_path / "logs")
    firewall.start()
    alice, bob = User(firewall.port, "alice"), User(firewall.port, "bob")
    yield firewall, alice, bob
    firewall.stop()


def log_rows(firewall):
    return [parse_line(line) for line in
            firewall.log_file.read_text().splitlines()]


def test_demo_script(net, tmp_path):
    firewall, alice, bob = net
    # 1. text passes
    protocol.send(alice.sock, {"type": "text", "to": "bob", "text": "hi"})
    assert alice.read()["decision"] == "pass"
    assert bob.read() == {"type": "text", "from": "alice", "text": "hi"}
    # 2. a normal image passes unchanged
    cover = cover_png(tmp_path / "cat.png")
    assert alice.send_image(cover)["decision"] == "pass"
    assert base64.b64decode(bob.read()["data"]) == cover.read_bytes()
    # 3. firewall off: the secret gets through
    secret = tmp_path / "cat_hidden.png"
    hiding.hide(cover, "attack at dawn", "k", secret)
    firewall.enabled = False
    assert alice.send_image(secret)["decision"] == "pass"
    got = tmp_path / "got.png"
    got.write_bytes(base64.b64decode(bob.read()["data"]))
    assert hiding.extract(got, "k") == "attack at dawn"
    # 4. firewall on: the same image is stopped, copied and logged
    firewall.enabled = True
    assert alice.send_image(secret)["decision"] == "block"
    assert bob.nothing_arrives()
    copies = list(firewall.quarantine.iterdir())
    assert [c.read_bytes() for c in copies] == [secret.read_bytes()]
    rows = log_rows(firewall)
    assert [r["decision"] for r in rows] == ["PASS", "PASS", "PASS", "BLOCK"]
    assert rows[2]["reasons"] == "firewall_off"
    assert "lsb_chi_square" in rows[3]["reasons"]


def test_log_line_matches_the_plan():
    line = format_line("2027-01-10 14:32:05", "alice", "bob", "image",
                       "cat.png", 0.91, "BLOCK",
                       ["lsb_chi_square", "appended_data"])
    assert line == ("2027-01-10 14:32:05 | from=alice | to=bob | type=image | "
                    "file=cat.png | score=0.91 | decision=BLOCK | "
                    "reasons=lsb_chi_square,appended_data")
    assert parse_line(line)["reasons"] == "lsb_chi_square,appended_data"


def test_decide():
    assert decide({"score": 0.5}, 0.5) == "block"
    assert decide({"score": 0.49}, 0.5) == "pass"


def test_malicious_file_name_cannot_escape_or_forge_the_log(net, tmp_path):
    firewall, alice, bob = net
    bad = tmp_path / "bad.png"
    bad.write_bytes(b"not an image")
    name = "../../evil.png\n2027-01-01 00:00:00 | from=x | decision=PASS"
    assert alice.send_image(bad, name=name)["decision"] == "block"
    assert len(firewall.log_file.read_text().splitlines()) == 1
    assert len(list(firewall.quarantine.iterdir())) == 1
    assert "/" not in clean_name("a/../b|c", "x")
    assert re.fullmatch(r"[\w.\- ]+", clean_name("x|y\n\r=", "x"))


def test_non_png_is_blocked(net, tmp_path):
    firewall, alice, bob = net
    out = io.BytesIO()
    Image.new("RGB", (50, 50)).save(out, "JPEG")
    path = tmp_path / "fake.png"
    path.write_bytes(out.getvalue())
    assert alice.send_image(path)["decision"] == "block"
    assert bob.nothing_arrives()


def test_unknown_type_and_absent_user(net):
    firewall, alice, bob = net
    protocol.send(alice.sock, {"type": "file", "to": "bob", "data": "x"})
    assert alice.read()["decision"] == "block"
    assert bob.nothing_arrives()
    protocol.send(alice.sock, {"type": "text", "to": "carol", "text": "hi"})
    assert alice.read()["decision"] == "undelivered"


def test_name_cannot_be_taken_twice(net):
    firewall, alice, bob = net
    assert User(firewall.port, "alice").hello["type"] == "error"
    protocol.send(bob.sock, {"type": "text", "to": "alice", "text": "hi"})
    assert alice.read()["from"] == "bob"
