"""Task 1: chat app. Run one window per user:

    python chat.py alice bob
    python chat.py bob alice

Everything goes to the firewall, never straight to the other user.
"""
import base64
import io
import queue
import socket
import sys
import tempfile
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from PIL import Image, ImageTk

import hiding
import protocol

IMAGE_DIR = Path(__file__).resolve().parent / "test_images"


class ChatApp:
    def __init__(self, root, name: str, peer: str, port=protocol.PORT):
        self.root, self.name, self.peer, self.port = root, name, peer, port
        self.sock = None
        self.inbox = queue.Queue()  # network thread -> GUI thread
        self.photos = []            # keeps thumbnails alive in Tk
        self.received = {}          # listbox label -> path of received image
        self.folder = Path(tempfile.mkdtemp(prefix=f"chat_{name}_"))
        self._build()
        self.connect()
        self._poll()

    # -- window -------------------------------------------------------------
    def _build(self):
        self.root.title(f"Chat - {self.name}")
        self.root.geometry("520x640")
        self.root.minsize(440, 480)
        top = ttk.Frame(self.root, padding=(10, 8))
        top.pack(fill="x")
        ttk.Label(top, text=f"{self.name}  \u2192  {self.peer}",
                  font=("TkDefaultFont", 15, "bold")).pack(side="left")
        self.status = ttk.Label(top, text="offline")
        self.status.pack(side="right")
        self.reconnect = ttk.Button(top, text="Reconnect",
                                    command=self.connect)

        # Pack the controls before the message view so they keep their space
        # when the window is small.
        secret = ttk.LabelFrame(self.root, text="Received images",
                                padding=8)
        secret.pack(side="bottom", fill="x", padx=10, pady=(4, 10))
        self.choice = ttk.Combobox(secret, state="readonly", width=24)
        self.choice.pack(side="left", fill="x", expand=True)
        ttk.Button(secret, text="Extract secret\u2026",
                   command=self.extract).pack(side="left", padx=(6, 0))

        images = ttk.Frame(self.root, padding=(10, 0))
        images.pack(side="bottom", fill="x")
        ttk.Button(images, text="Send image\u2026",
                   command=self.pick_image).pack(side="left")
        ttk.Button(images, text="Hide a message in an image\u2026",
                   command=self.hide_dialog).pack(side="left", padx=6)

        entry = ttk.Frame(self.root, padding=(10, 6))
        entry.pack(side="bottom", fill="x")
        self.text = ttk.Entry(entry)
        self.text.pack(side="left", fill="x", expand=True)
        self.text.bind("<Return>", lambda _: self.send_text())
        ttk.Button(entry, text="Send",
                   command=self.send_text).pack(side="left", padx=(6, 0))

        middle = ttk.Frame(self.root, padding=(10, 0))
        middle.pack(fill="both", expand=True)
        self.view = tk.Text(middle, wrap="word", state="disabled", padx=8,
                            pady=8, bg="white", fg="#222222", relief="flat")
        bar = ttk.Scrollbar(middle, command=self.view.yview)
        self.view.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.view.pack(side="left", fill="both", expand=True)
        self.view.tag_configure("me", foreground="#1f5fbf")
        self.view.tag_configure("peer", foreground="#1b7a3d")
        self.view.tag_configure("note", foreground="#777777")
        self.view.tag_configure("blocked", foreground="#c22f2f")
        self.text.focus_set()

    def show(self, line: str, tag="", image: bytes | None = None):
        self.view.configure(state="normal")
        self.view.insert("end", line + "\n", tag)
        if image is not None:
            try:
                with Image.open(io.BytesIO(image)) as im:
                    thumb = im.convert("RGB")
                thumb.thumbnail((220, 160))
                photo = ImageTk.PhotoImage(thumb, master=self.root)
                self.photos.append(photo)
                self.view.image_create("end", image=photo)
                self.view.insert("end", "\n")
            except (OSError, ValueError, Image.DecompressionBombError):
                self.view.insert("end", "(image cannot be shown)\n", "note")
        self.view.configure(state="disabled")
        self.view.see("end")

    # -- network --------------------------------------------------------------
    def connect(self):
        self.reconnect.pack_forget()
        try:
            sock = socket.create_connection((protocol.HOST, self.port), 5)
            sock.settimeout(None)
            protocol.send(sock, {"type": "hello", "name": self.name})
        except OSError:
            self._offline("firewall is not running")
            return
        self.sock = sock
        threading.Thread(target=self._listen, args=(sock,),
                         daemon=True).start()

    def _listen(self, sock):
        try:
            while (message := protocol.receive(sock)) is not None:
                self.inbox.put(message)
        except (OSError, ValueError):
            pass
        self.inbox.put({"type": "closed"})

    def _offline(self, why: str):
        self.sock = None
        self.status.configure(text=why)
        self.reconnect.pack(side="right", padx=6)

    def _send(self, message: dict) -> bool:
        if self.sock is None:
            messagebox.showerror("Not connected",
                                 "Start the firewall, then press Reconnect.",
                                 parent=self.root)
            return False
        try:
            protocol.send(self.sock, {"to": self.peer, **message})
            return True
        except (OSError, ValueError) as error:
            messagebox.showerror("Not sent", str(error), parent=self.root)
            return False

    def _poll(self):
        while True:
            try:
                message = self.inbox.get_nowait()
            except queue.Empty:
                break
            self._on_message(message)
        self.root.after(80, self._poll)

    def _on_message(self, message: dict):
        kind = message["type"]
        if kind == "text":
            self.show(f"{message['from']}: {message['text']}", "peer")
        elif kind == "image":
            data = base64.b64decode(message["data"])
            label = f"{len(self.received) + 1}. {message['file']}"
            path = self.folder / f"{len(self.received) + 1}_{message['file']}"
            path.write_bytes(data)
            self.received[label] = path
            self.choice["values"] = list(self.received)
            self.choice.set(label)
            self.show(f"{message['from']} sent {message['file']}", "peer",
                      data)
        elif kind == "receipt":
            what, detail = message["what"], message["detail"]
            if message["decision"] == "block":
                self.show(f"Firewall blocked {what} ({detail})", "blocked")
            elif message["decision"] == "undelivered":
                self.show(f"Not delivered: {detail}", "blocked")
        elif kind in ("status", "error"):
            self.status.configure(text=message["text"])
        elif kind == "closed":
            self._offline("disconnected")

    # -- actions --------------------------------------------------------------
    def send_text(self):
        text = self.text.get().strip()
        if text and self._send({"type": "text", "text": text}):
            self.show(f"{self.name}: {text}", "me")
            self.text.delete(0, "end")

    def _ask_png(self):
        return filedialog.askopenfilename(
            parent=self.root, title="Choose a PNG image",
            initialdir=IMAGE_DIR if IMAGE_DIR.exists() else None,
            filetypes=[("PNG images", "*.png")])

    def pick_image(self):
        path = self._ask_png()
        if path:
            self.send_image(path)

    def send_image(self, path) -> bool:
        try:
            data = Path(path).read_bytes()
        except OSError as error:
            messagebox.showerror("Cannot read image", str(error),
                                 parent=self.root)
            return False
        name = Path(path).name
        if not self._send({"type": "image", "file": name,
                           "data": base64.b64encode(data).decode()}):
            return False
        self.show(f"{self.name} sent {name}", "me", data)
        return True

    def hide_dialog(self):
        path = self._ask_png()
        if not path:
            return
        window = tk.Toplevel(self.root)
        window.title("Hide a message")
        window.transient(self.root)
        frame = ttk.Frame(window, padding=12)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=f"Image: {Path(path).name}").pack(anchor="w")
        ttk.Label(frame, text="Secret message").pack(anchor="w", pady=(8, 0))
        message = tk.Text(frame, height=5, width=44, wrap="word")
        message.pack(fill="both", expand=True)
        ttk.Label(frame, text="Key (the receiver needs the same one)").pack(
            anchor="w", pady=(8, 0))
        key = ttk.Entry(frame, show="\u2022")
        key.pack(fill="x")

        def go():
            secret = message.get("1.0", "end-1c")
            if not secret or not key.get():
                messagebox.showwarning("Missing", "Enter a message and a key.",
                                       parent=window)
                return
            try:
                out = self.folder / f"{Path(path).stem}_hidden.png"
                hiding.hide(path, secret, key.get(), out)
            except (ValueError, OSError) as error:
                messagebox.showerror("Cannot hide message", str(error),
                                     parent=window)
                return
            if self.send_image(out):
                window.destroy()

        ttk.Button(frame, text="Hide and send", command=go).pack(
            anchor="e", pady=(10, 0))
        message.focus_set()

    def extract(self):
        path = self.received.get(self.choice.get())
        if not path:
            messagebox.showinfo("No image", "No image has been received yet.",
                                parent=self.root)
            return
        window = tk.Toplevel(self.root)
        window.title("Extract secret")
        window.transient(self.root)
        frame = ttk.Frame(window, padding=12)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=f"Key for {self.choice.get()}").pack(anchor="w")
        key = ttk.Entry(frame, show="\u2022", width=32)
        key.pack(fill="x", pady=(4, 0))

        def go(_event=None):
            if not key.get():
                return
            try:
                secret = hiding.extract(path, key.get())
            except (ValueError, OSError) as error:
                messagebox.showerror("Nothing extracted", str(error),
                                     parent=window)
                return
            window.destroy()
            self.show(f"Secret extracted: {secret}", "blocked")

        key.bind("<Return>", go)
        ttk.Button(frame, text="Extract", command=go).pack(
            anchor="e", pady=(10, 0))
        key.focus_set()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: python chat.py <your name> <other user's name>")
    window = tk.Tk()
    ChatApp(window, sys.argv[1], sys.argv[2])
    window.mainloop()
