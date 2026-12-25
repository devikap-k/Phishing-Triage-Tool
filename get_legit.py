#!/usr/bin/env python3
"""Fetch only the legitimate samples, retrying dropped downloads. Run inside the project folder."""
import random
import subprocess
import sys
import tarfile
from pathlib import Path

from download_samples import HAM_BASE, HAM_SETS, ROOT, save


def members_of(path):
    """Return the email bytes in an archive, or None if it is missing or incomplete."""
    try:
        with tarfile.open(path, "r:bz2") as tar:
            return [tar.extractfile(m).read() for m in tar.getmembers()
                    if m.isfile() and Path(m.name).name != "cmds"]
    except (OSError, EOFError, tarfile.TarError):
        return None


rng = random.Random(42)
archives = ROOT / "_archives"
archives.mkdir(parents=True, exist_ok=True)
chosen = []
for name, count in HAM_SETS.items():
    path = archives / name
    if members_of(path) is None:
        subprocess.run(["wget", "-c", "--tries=20", "--waitretry=5",
                        "--retry-connrefused", "-O", str(path), HAM_BASE + name])
    emails = members_of(path)
    if emails is None:
        sys.exit(f"{name} is still incomplete. Run this script again.")
    chosen += rng.sample(emails, count)
rng.shuffle(chosen)
save("legit", chosen)
for split in ("dev", "test"):
    for label in ("phishing", "legit"):
        print(f"{split}/{label}: {len(list((ROOT / split / label).glob('*.eml')))}")
