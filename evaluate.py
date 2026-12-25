#!/usr/bin/env python3
"""Measure the tool.

  python3 evaluate.py dev                use while changing rules
  python3 evaluate.py test               use for final numbers
  python3 evaluate.py test --lookup      add online lookups (slow, limited per day)
"""
import csv
import sys

from triage import ROOT, VERDICT_SUSPICIOUS, Lookup, analyse


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("dev", "test"):
        sys.exit(__doc__)
    split = sys.argv[1]
    lookup = Lookup() if "--lookup" in sys.argv else None
    counts = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
    rows, errors = [], 0

    for label in ("phishing", "legit"):
        files = sorted((ROOT / "samples" / split / label).glob("*.eml"))
        if not files:
            sys.exit("No samples found. Run: python3 download_samples.py")
        for number, path in enumerate(files, 1):
            try:
                r = analyse(path, lookup, vt_limit=1)
            except Exception as error:  # keep going, but count and show it
                print(f"Could not read {path.name}: {error}")
                errors += 1
                continue
            flagged = r["score"] >= VERDICT_SUSPICIOUS
            if label == "phishing":
                counts["tp" if flagged else "fn"] += 1
            else:
                counts["fp" if flagged else "tn"] += 1
            rows.append([path.name, label, r["verdict"], r["score"],
                         "; ".join(reason for _, reason in r["findings"])])
            if lookup and number % 10 == 0:
                print(f"{label}: {number}/{len(files)}")

    tp, fn, fp, tn = (counts[k] for k in ("tp", "fn", "fp", "tn"))
    total = tp + fn + fp + tn
    print(f"\nEmails checked        : {total} (unreadable: {errors})")
    print(f"Phishing caught       : {tp}   missed: {fn}")
    print(f"Legit passed          : {tn}   wrongly flagged: {fp}")
    print(f"Accuracy              : {(tp + tn) / total:.1%}")
    print(f"Precision             : {tp / (tp + fp) if tp + fp else 0:.1%}")
    print(f"Detection rate        : {tp / (tp + fn) if tp + fn else 0:.1%}")
    print(f"False positive rate   : {fp / (fp + tn) if fp + tn else 0:.1%}")

    out = ROOT / "reports" / f"results_{split}.csv"
    with open(out, "w", newline="", encoding="utf-8", errors="replace") as f:
        writer = csv.writer(f)
        writer.writerow(["file", "true_label", "verdict", "score", "reasons"])
        writer.writerows(rows)
    print(f"Details saved to {out}")


if __name__ == "__main__":
    main()
