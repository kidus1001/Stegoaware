"""Task 5: firewall dashboard. Starts the firewall and shows what it does.

    python dashboard.py

The table is read from logs/firewall.log, so it shows exactly what was logged.
"""
import tkinter as tk
from tkinter import messagebox, ttk

from PIL import Image, ImageTk

import protocol
from firewall import Firewall, parse_line

COLUMNS = {"time": 145, "from": 65, "to": 65, "type": 55, "file": 170,
           "score": 50, "decision": 70, "reasons": 190}


class Dashboard:
    def __init__(self, root, firewall: Firewall):
        self.root, self.firewall = root, firewall
        self.offset = 0       # how much of firewall.log has been shown
        self.partial = b""    # a line still being written
        self.counts = {"PASS": 0, "BLOCK": 0}
        self.shown_files = None
        self.photo = None
        self._build()
        self._refresh()

    def _build(self):
        self.root.title("Stego-aware firewall")
        self.root.geometry("1000x680")
        self.root.minsize(820, 520)

        top = ttk.Frame(self.root, padding=10)
        top.pack(fill="x")
        self.state = tk.Label(top, width=14, pady=6, fg="white",
                              font=("TkDefaultFont", 14, "bold"))
        self.state.pack(side="left")
        self.toggle_button = ttk.Button(top, command=self.toggle)
        self.toggle_button.pack(side="left", padx=10)
        ttk.Label(top, text="Block at score \u2265").pack(side="left",
                                                       padx=(16, 4))
        self.slider = ttk.Scale(top, from_=0.05, to=1.0, length=200,
                                value=self.firewall.threshold,
                                command=self.set_threshold)
        self.slider.pack(side="left")
        self.threshold = ttk.Label(top, width=5)
        self.threshold.pack(side="left", padx=4)
        self.total = ttk.Label(top)
        self.total.pack(side="right")

        panes = ttk.PanedWindow(self.root, orient="vertical")
        panes.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        log = ttk.LabelFrame(panes, text="Messages", padding=4)
        self.table = ttk.Treeview(log, columns=list(COLUMNS), show="headings",
                                  height=11)
        for name, width in COLUMNS.items():
            self.table.heading(name, text=name.capitalize(), anchor="w")
            self.table.column(name, width=width, anchor="w",
                              stretch=name in ("file", "reasons"))
        self.table.tag_configure("BLOCK", background="#f9d9d9",
                                 foreground="#8f1d1d")
        self.table.tag_configure("OFF", background="#fdf0cf",
                                 foreground="#6b4e00")
        bar = ttk.Scrollbar(log, command=self.table.yview)
        self.table.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.table.pack(fill="both", expand=True)
        panes.add(log, weight=3)

        blocked = ttk.LabelFrame(panes, text="Blocked images", padding=4)
        self.files = tk.Listbox(blocked, width=48, exportselection=False)
        self.files.pack(side="left", fill="both", expand=True)
        self.files.bind("<<ListboxSelect>>", lambda _: self.preview())
        self.picture = ttk.Label(blocked, anchor="center",
                                 text="No blocked images")
        self.picture.pack(side="left", fill="both", expand=True, padx=8)
        panes.add(blocked, weight=2)

        self._show_state()
        self.set_threshold(self.firewall.threshold)

    def toggle(self):
        self.firewall.enabled = not self.firewall.enabled
        self._show_state()

    def _show_state(self):
        on = self.firewall.enabled
        self.state.configure(text="Firewall ON" if on else "Firewall OFF",
                             bg="#1b7a3d" if on else "#c22f2f")
        self.toggle_button.configure(text="Turn off" if on else "Turn on")

    def set_threshold(self, value):
        value = round(float(value), 2)
        self.firewall.threshold = value
        self.threshold.configure(text=f"{value:.2f}")

    def _refresh(self):
        self._read_log()
        self._read_quarantine()
        self.root.after(300, self._refresh)

    def _read_log(self):
        if self.firewall.log_file.stat().st_size < self.offset:
            self.offset, self.partial = 0, b""  # log was cleared
            self.counts = {"PASS": 0, "BLOCK": 0}
            self.table.delete(*self.table.get_children())
        with open(self.firewall.log_file, "rb") as log:
            log.seek(self.offset)
            new = log.read()
        self.offset += len(new)
        *lines, self.partial = (self.partial + new).split(b"\n")
        for line in lines:
            row = parse_line(line.decode("utf-8", "replace"))
            if not row:
                continue
            decision = row.get("decision", "")
            self.counts[decision] = self.counts.get(decision, 0) + 1
            tag = "OFF" if row.get("reasons") == "firewall_off" else decision
            item = self.table.insert("", "end", tags=(tag,),
                                     values=[row.get(c, "") for c in COLUMNS])
            self.table.see(item)
        self.total.configure(text=f"{self.counts['PASS']} passed   "
                                  f"{self.counts['BLOCK']} blocked")

    def _read_quarantine(self):
        names = sorted((p.name for p in self.firewall.quarantine.iterdir()
                        if not p.name.startswith(".")), reverse=True)
        if names == self.shown_files:
            return
        self.shown_files = names
        self.files.delete(0, "end")
        self.files.insert("end", *names)
        if names:
            self.files.selection_set(0)  # newest first
        self.preview()

    def preview(self):
        chosen = self.files.curselection()
        self.photo = None
        if not chosen:
            self.picture.configure(image="", text="No blocked images")
            return
        path = self.firewall.quarantine / self.files.get(chosen[0])
        try:
            with Image.open(path) as im:
                thumb = im.convert("RGB")
            thumb.thumbnail((360, 220))
            self.photo = ImageTk.PhotoImage(thumb, master=self.root)
            self.picture.configure(image=self.photo, text="")
        except (OSError, ValueError, Image.DecompressionBombError):
            self.picture.configure(image="", text="Not a readable image")


if __name__ == "__main__":
    root = tk.Tk()
    try:
        firewall = Firewall()
    except OSError as error:
        root.withdraw()
        messagebox.showerror("Cannot start the firewall",
                             f"Port {protocol.PORT}: {error}")
        raise SystemExit(1)
    firewall.start()
    Dashboard(root, firewall)
    root.mainloop()
    firewall.stop()
