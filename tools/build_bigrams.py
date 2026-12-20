"""Offline helper: derive the 'common English bigram' table embedded in
redactor/entropy.py.  Not used at runtime.

Source: identifiers/words from the Python stdlib ``.py`` files (code + prose
mixed), EXCLUDING the held-out split (see ``is_holdout``) which
bench/entropy_stress.py uses to measure false positives.  /usr/share/doc and
/usr/share/common-licenses are never used here, so they are a fully
independent prose corpus for the benchmark.

Usage:  python3 tools/build_bigrams.py [files...]   (MASS=0.99 by default)
"""
import glob
import os
import re
import sys
import zlib
from collections import Counter

STDLIB_DIR = os.path.dirname(os.__file__)
HOLDOUT_MOD = 4


def is_holdout(path: str) -> bool:
    """Deterministic 1-in-4 file split, keyed on the path relative to the stdlib."""
    rel = os.path.relpath(path, STDLIB_DIR)
    return zlib.crc32(rel.encode()) % HOLDOUT_MOD == 0


def stdlib_files():
    return sorted(glob.glob(os.path.join(STDLIB_DIR, "**/*.py"), recursive=True))


def train_files():
    return [p for p in stdlib_files() if not is_holdout(p)]


def build(paths, mass=0.99):
    c = Counter()
    for p in paths:
        try:
            with open(p, errors="ignore") as fh:
                txt = fh.read()
        except OSError:
            continue
        for w in re.findall(r"[A-Z]?[a-z]+", txt):
            w = w.lower()
            if len(w) < 3:
                continue
            for a, b in zip(w, w[1:]):
                c[a + b] += 1
    total = sum(c.values())
    acc = 0
    keep = []
    for bg, n in c.most_common():
        acc += n
        keep.append(bg)
        if acc / total >= mass:
            break
    return sorted(keep)


def main():
    paths = sys.argv[1:] or train_files()
    keep = build(paths, float(os.environ.get("MASS", "0.99")))
    print(len(keep), "bigrams from", len(paths), "files", file=sys.stderr)
    print(" ".join(keep))


if __name__ == "__main__":
    main()
