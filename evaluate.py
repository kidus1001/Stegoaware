"""Task 6: measure how often the detector is right.

    python evaluate.py

Part 1 scores every image in test_images/. Part 2 hides unpadded data of
different sizes in the clean images, to show how small a message must be
before it slips through. Results are printed and saved in results/.
"""
import csv
import io
import os
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from detector import scan
from firewall import DEFAULT_THRESHOLD, decide
from hiding import OVERHEAD, hide

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
SIZES = [128, 512, 1024, 2048, 4096, 8192, 16384, 32768]  # hidden bytes


def scan_one(path):
    result = scan(path)
    return path, result["score"], result["reasons"]


def hide_and_scan(job):
    path, size = job
    with tempfile.TemporaryDirectory() as folder:
        out = hide(path, "x" * (size - OVERHEAD), "key",
                   Path(folder) / "out.png", pad_to=0)
        return size, scan(out)["score"]


def main():
    clean = sorted((HERE / "test_images" / "clean").glob("*.png"))
    hidden = sorted((HERE / "test_images" / "hidden").glob("*.png"))
    if not clean or not hidden:
        raise SystemExit("no test images: run make_test_images.py first")
    RESULTS.mkdir(exist_ok=True)
    out = io.StringIO()

    def say(text=""):
        print(text)
        out.write(text + "\n")

    workers = min(4, os.cpu_count() or 1)
    with ProcessPoolExecutor(workers) as pool:
        scans = list(pool.map(scan_one, clean + hidden))
        sweep = list(pool.map(hide_and_scan,
                              [(p, s) for s in SIZES for p in clean]))

    rows = []
    for path, score, reasons in scans:
        truth = path.parent.name
        blocked = decide({"score": score}, DEFAULT_THRESHOLD) == "block"
        rows.append([path.name, truth, f"{score:.2f}",
                     "block" if blocked else "pass",
                     "yes" if blocked == (truth == "hidden") else "no",
                     " ".join(reasons)])
    with open(RESULTS / "scores.csv", "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["file", "truth", "score", "decision", "correct",
                         "reasons"])
        writer.writerows(rows)

    false_pos = [r for r in rows if r[1] == "clean" and r[4] == "no"]
    false_neg = [r for r in rows if r[1] == "hidden" and r[4] == "no"]
    right = len(rows) - len(false_pos) - len(false_neg)
    say(f"Test set, threshold {DEFAULT_THRESHOLD}")
    say(f"  correct          {right} / {len(rows)}")
    say(f"  false positives  {len(false_pos)} / {len(clean)} clean images")
    say(f"  false negatives  {len(false_neg)} / {len(hidden)} hidden images")
    for row in false_pos + false_neg:
        say(f"    wrong: {row[1]}/{row[0]} score {row[2]}")

    say()
    say("Unpadded messages: how much hidden data is needed to be caught")
    say("  hidden bytes   caught")
    for size in SIZES:
        scores = [s for n, s in sweep if n == size]
        caught = sum(s >= DEFAULT_THRESHOLD for s in scores)
        say(f"  {size:>12}   {caught} / {len(scores)}")
    (RESULTS / "accuracy.txt").write_text(out.getvalue())


if __name__ == "__main__":
    main()
