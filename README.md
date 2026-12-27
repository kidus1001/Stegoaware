# Stego-aware firewall

CS431 Computer System Security, group project. Two chat windows talk through a
firewall that lets text and normal images pass, and blocks images that carry a
hidden message.

## Set up and run

```
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt     # Windows: .venv\Scripts\pip
.venv/bin/python run_demo.py                  # Windows: .venv\Scripts\python
```

This opens the firewall dashboard, alice's window and bob's window. Close the
dashboard to stop everything. If `import tkinter` fails, install Tk
(`brew install python-tk` or `apt install python3-tk`).

## Demo script

1. alice sends a text. It passes.
2. alice clicks **Send image** and picks one from `test_images/clean`. It passes.
3. On the dashboard click **Turn off**. alice clicks **Hide a message in an
   image**, picks a clean image, and types a secret and a key. bob clicks
   **Extract secret** and enters the same key: the secret appears.
4. Click **Turn on**. alice sends the same image and secret again. It is
   blocked, shown in red on the dashboard, and saved in `logs/quarantine/`.

## Files

| Task | File | What it does |
|---|---|---|
| 1 | `chat.py` | Chat window |
| 1, 3 | `protocol.py` | Message format on the socket |
| 2 | `hiding.py` | `hide(image_path, message, key)`, `extract(image_path, key)` |
| 2 | `make_test_images.py` | Rebuilds `test_images/` (needs internet) |
| 3 | `firewall.py` | Relay, `decide(scan_result, threshold)`, `logs/firewall.log` |
| 4 | `detector.py` | `scan(image_path)` returns `{score, reasons}` |
| 5 | `dashboard.py` | Firewall GUI |
| 6 | `evaluate.py` | Accuracy, saved in `results/` |
| 6 | `tests/` | Run with `.venv/bin/python -m pytest` |

Text messages are logged with `file=-`, `score=-` and `reasons=-`. Images sent
while the firewall is off are not scanned, and are logged with
`reasons=firewall_off`.

## How the detector works

- **appended_data**: any bytes after the PNG end marker.
- **lsb_chi_square**: hiding encrypted bits makes the values 2k and 2k+1 equally
  common. The chi-square test measures that. Smooth clean photos can look the
  same, so the test is repeated on the shifted pairs (2k+1, 2k+2), which hiding
  does not even out. The score is high only when the two results disagree.

Files that are not PNG, or cannot be read, are blocked because they cannot be
inspected.

## Results

At threshold 0.5, on 50 clean and 50 hidden images that were not used to design
the detector: 100 of 100 correct, no false positives, no false negatives. On the
60 separate photos used during design, 2 clean ones scored 0.5 or more, so false
positives do happen. Details are in `results/`.

## Limits

- `hide()` pads every message to 8 KB of hidden data. This conceals the message
  length, but also makes short messages much easier to detect. With padding off
  (`pad_to=0`), 128 hidden bytes were caught in only 3 of 50 images, and 512
  bytes in 45 of 50.
- The detector looks for data embedded in order from the first pixel. Bits
  scattered over the whole image, or LSB matching (adding or subtracting 1),
  would be harder to catch.
- Text in PNG metadata chunks is not checked.
- The chat itself is not encrypted or password protected. It only listens on
  this computer.
