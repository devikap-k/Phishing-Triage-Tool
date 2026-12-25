#!/usr/bin/env python3
"""Download public email samples: 250 phishing + 250 legitimate, split into dev and test sets."""
import io
import random
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "samples"
PHISHING_REPO = "https://github.com/rf-peixoto/phishing_pot.git"
HAM_BASE = "https://spamassassin.apache.org/old/publiccorpus/"
HAM_SETS = {"20030228_easy_ham.tar.bz2": 200, "20030228_hard_ham.tar.bz2": 50}
DEV_SHARE = 0.2  # 50 of each class for building rules, 200 of each for testing


def save(label, emails):
    """emails is a list of raw bytes. Files get new, safe names."""
    cut = int(len(emails) * DEV_SHARE)
    for number, data in enumerate(emails):
        split = "dev" if number < cut else "test"
        folder = ROOT / split / label
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{label}_{number + 1:03}.eml").write_bytes(data)


def get_phishing(rng):
    print("Downloading phishing samples (this can take a few minutes)...")
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["git", "clone", "--depth", "1", PHISHING_REPO, tmp], check=True)
        files = sorted(p for p in Path(tmp, "email").glob("*.eml") if not p.is_symlink())
        return [p.read_bytes() for p in rng.sample(files, 250)]


def get_legit(rng):
    chosen = []
    for name, count in HAM_SETS.items():
        print(f"Downloading {name}...")
        with urllib.request.urlopen(HAM_BASE + name, timeout=120) as response:
            archive = io.BytesIO(response.read())
        with tarfile.open(fileobj=archive, mode="r:bz2") as tar:
            members = [m for m in tar.getmembers()
                       if m.isfile() and Path(m.name).name != "cmds"]
            for member in rng.sample(members, count):
                chosen.append(tar.extractfile(member).read())
    rng.shuffle(chosen)
    return chosen


def main():
    if ROOT.exists():
        shutil.rmtree(ROOT)
    rng = random.Random(42)  # fixed seed, so the selection can be repeated
    save("phishing", get_phishing(rng))
    save("legit", get_legit(rng))
    for split in ("dev", "test"):
        for label in ("phishing", "legit"):
            print(f"{split}/{label}: {len(list((ROOT / split / label).glob('*.eml')))}")


if __name__ == "__main__":
    main()
