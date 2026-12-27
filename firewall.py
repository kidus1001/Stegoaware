"""Task 3: firewall relay and logging.

Every chat message passes through here. Text and clean images are forwarded;
suspicious images are quarantined and never reach the receiver.

Run `python dashboard.py` for the firewall with its GUI, or
`python firewall.py` for the relay alone.
"""
import base64
import binascii
import re
import socket
import threading
import time
from pathlib import Path

import protocol
from detector import scan

LOG_DIR = Path(__file__).resolve().parent / "logs"
DEFAULT_THRESHOLD = 0.5


def decide(scan_result: dict, threshold: float) -> str:
    return "block" if scan_result["score"] >= threshold else "pass"


def clean_name(value, fallback: str) -> str:
    """Make a sender-supplied name safe for a path and for a log line."""
    name = str(value or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r"[^\w.\- ]", "_", name).strip(". ")[-80:]
    return name or fallback


def format_line(when, sender, to, kind, file="-", score=None,
                decision="PASS", reasons=()) -> str:
    """One firewall.log line, in the format fixed by the project plan."""
    shown = "-" if score is None else f"{score:.2f}"
    return (f"{when} | from={sender} | to={to} | type={kind} | file={file} | "
            f"score={shown} | decision={decision} | "
            f"reasons={','.join(reasons) or '-'}")


def parse_line(line: str) -> dict | None:
    """Turn a log line back into a dict (used by the dashboard)."""
    when, *fields = line.rstrip("\n").split(" | ")
    if len(fields) != 7 or not all("=" in field for field in fields):
        return None
    return {"time": when, **dict(field.split("=", 1) for field in fields)}


class Firewall:
    def __init__(self, host=protocol.HOST, port=protocol.PORT,
                 log_dir=LOG_DIR, threshold=DEFAULT_THRESHOLD):
        self.enabled = True
        self.threshold = threshold
        self.log_dir = Path(log_dir)
        self.log_file = self.log_dir / "firewall.log"
        self.quarantine = self.log_dir / "quarantine"
        self.quarantine.mkdir(parents=True, exist_ok=True)
        self.log_file.touch()
        self._clients = {}  # name -> (socket, lock for writing to it)
        self._lock = threading.Lock()
        self._server = socket.create_server((host, port))
        self.port = self._server.getsockname()[1]

    def start(self) -> None:
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                sock, _ = self._server.accept()
            except OSError:
                return  # stop() closed the server
            threading.Thread(target=self._client, args=(sock,),
                             daemon=True).start()

    def stop(self) -> None:
        self._server.close()
        with self._lock:
            clients = list(self._clients.values())
        for sock, _ in clients:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    # -- one connected chat user ------------------------------------------
    def _client(self, sock) -> None:
        name, me = None, (sock, threading.Lock())
        try:
            hello = protocol.receive(sock)
            if not hello or hello.get("type") != "hello":
                return
            wanted = clean_name(hello.get("name"), "user")
            with self._lock:
                taken = wanted in self._clients
                if not taken:
                    self._clients[wanted] = me
            if taken:
                protocol.send(sock, {"type": "error",
                                     "text": f"{wanted} is already connected"})
                return
            name = wanted
            self._deliver(me, {"type": "status", "text": "connected"})
            while (message := protocol.receive(sock)) is not None:
                self._deliver(me, self.handle(name, message))
        except (OSError, ValueError):
            pass  # broken connection or malformed data: drop this client
        finally:
            if name:
                with self._lock:
                    self._clients.pop(name, None)
            sock.close()

    @staticmethod
    def _deliver(client, message: dict) -> None:
        sock, write_lock = client
        with write_lock:
            protocol.send(sock, message)

    # -- the firewall itself ----------------------------------------------
    def handle(self, sender: str, message: dict) -> dict:
        """Inspect one message, forward or block it, return the sender's receipt.

        The forwarded message is rebuilt from the inspected fields only, so a
        sender cannot attach anything the firewall did not look at.
        """
        to = clean_name(message.get("to"), "-")
        kind = message.get("type")
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")

        if kind == "text":
            forward = {"type": "text", "from": sender,
                       "text": str(message.get("text", ""))}
            self._log(format_line(stamp, sender, to, "text"))
            return self._forward(to, forward, "text")

        if kind != "image":
            self._log(format_line(stamp, sender, to, "unknown",
                                  decision="BLOCK",
                                  reasons=["unknown_type"]))
            return self._receipt("block", "message", "unknown type")

        file = clean_name(message.get("file"), "image.png")
        try:
            data = base64.b64decode(message.get("data", ""), validate=True)
        except (binascii.Error, TypeError, ValueError):
            data = b""  # not an image: the scan below rejects it

        score, reasons, decision = None, ["firewall_off"], "pass"
        if self.enabled:
            result = scan(data)
            score, reasons = result["score"], result["reasons"]
            decision = decide(result, self.threshold)
        if decision == "block":
            # Save before logging, so the dashboard finds the file.
            self._quarantine(stamp, file, data)
        self._log(format_line(stamp, sender, to, "image", file, score,
                              decision.upper(), reasons))
        if decision == "block":
            return self._receipt("block", file, ", ".join(reasons))
        return self._forward(to, {
            "type": "image", "from": sender, "file": file,
            "data": base64.b64encode(data).decode()}, file)

    def _forward(self, to: str, message: dict, what: str) -> dict:
        with self._lock:
            client = self._clients.get(to)
        if client:
            try:
                self._deliver(client, message)
                return self._receipt("pass", what, "delivered")
            except OSError:
                pass
        return self._receipt("undelivered", what, f"{to} is not connected")

    @staticmethod
    def _receipt(decision: str, what: str, detail: str) -> dict:
        return {"type": "receipt", "decision": decision, "what": what,
                "detail": detail}

    def _quarantine(self, stamp: str, file: str, data: bytes) -> None:
        prefix = re.sub(r"\D", "", stamp)
        number = 0
        while True:
            path = self.quarantine / f"{prefix}_{number:03d}_{file}"
            try:
                with open(path, "xb") as out:
                    out.write(data)
                return
            except FileExistsError:
                number += 1

    def _log(self, line: str) -> None:
        with self._lock, open(self.log_file, "a", encoding="utf-8") as log:
            log.write(line + "\n")


if __name__ == "__main__":
    firewall = Firewall()
    print(f"Firewall listening on {protocol.HOST}:{firewall.port}, "
          f"logging to {firewall.log_dir}")
    try:
        firewall.serve()
    except KeyboardInterrupt:
        firewall.stop()
