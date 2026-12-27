"""Open the dashboard and both chat windows. Close the dashboard to stop."""
import socket
import subprocess
import sys
import time
from pathlib import Path

import protocol

HERE = Path(__file__).resolve().parent


def start(*args):
    return subprocess.Popen([sys.executable, *args], cwd=HERE)


def listening() -> bool:
    try:
        socket.create_connection((protocol.HOST, protocol.PORT), 1).close()
        return True
    except OSError:
        return False


if __name__ == "__main__":
    if listening():
        sys.exit(f"Port {protocol.PORT} is in use. Is the firewall already open?")
    dashboard = start("dashboard.py")
    while not listening():
        if dashboard.poll() is not None:
            sys.exit("The dashboard did not start.")
        time.sleep(0.2)
    chats = [start("chat.py", "alice", "bob"), start("chat.py", "bob", "alice")]
    try:
        dashboard.wait()
    except KeyboardInterrupt:
        dashboard.terminate()
    finally:
        for chat in chats:
            chat.terminate()
