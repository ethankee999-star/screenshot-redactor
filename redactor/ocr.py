"""OCR backends.  Both produce the same structure: a list of :class:`Line`
objects, each a list of :class:`Word` with pixel boxes (top-left origin) in
the coordinate space of the *input* image.

* ``tesseract`` – used on Linux / for tests.  Runs the ``tesseract`` CLI as
  local subprocesses (no network).  To stay under 1 s on a full retina
  screen the image is cut into overlapping horizontal bands that are OCR'd
  in parallel; each word is kept only from the band whose *core* contains
  its vertical centre, so text cut by a band edge is read from the
  neighbouring band where it is whole.
* ``vision`` – macOS.  Calls the small compiled Swift helper
  (``macos/vcc-helper``) which uses Apple's on-device Vision framework.

Any failure raises :class:`OCRError`; callers must fail closed.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import List, Optional

from PIL import Image, ImageOps


class OCRError(RuntimeError):
    pass


@dataclass
class Word:
    text: str
    x: int
    y: int
    w: int
    h: int
    conf: float = -1.0

    @property
    def cy(self) -> float:
        return self.y + self.h / 2


@dataclass
class Line:
    words: List[Word] = field(default_factory=list)

    @property
    def text(self) -> str:
        return " ".join(w.text for w in self.words)

    def word_spans(self):
        """Yield (start, end, word) character spans within :attr:`text`."""
        pos = 0
        for w in self.words:
            yield pos, pos + len(w.text), w
            pos += len(w.text) + 1


# ---------------------------------------------------------------------------
# tesseract backend
# ---------------------------------------------------------------------------
BAND_CORE = int(os.environ.get("VCC_BAND_CORE", "150"))  # px of core per band
BAND_OVERLAP = int(os.environ.get("VCC_BAND_OVERLAP", "90"))  # > tallest text line
TESSERACT_TIMEOUT = float(os.environ.get("VCC_OCR_TIMEOUT", "20"))


def _tesseract_bin() -> str:
    exe = os.environ.get("VCC_TESSERACT") or shutil.which("tesseract")
    if not exe:
        raise OCRError("tesseract not found on PATH (set VCC_TESSERACT)")
    return exe


def effective_cpus() -> int:
    """CPUs we may actually use (respects cgroup quotas in containers)."""
    n = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 2)
    try:
        quota, period = open("/sys/fs/cgroup/cpu.max").read().split()
        if quota != "max":
            n = min(n, max(1, int(int(quota) / int(period))))
    except (OSError, ValueError):
        pass
    return max(1, n)


def _maybe_invert(g: Image.Image) -> Image.Image:
    """Dark-background regions are inverted (tesseract prefers dark on light)."""
    mean = g.resize((1, 1), Image.BOX).getpixel((0, 0))
    return ImageOps.invert(g) if mean < 128 else g


def _run_tesseract(img: Image.Image, exe: str) -> List[dict]:
    """OCR one (already prepared) grayscale image; return word dicts with
    tesseract's block/par/line ids."""
    import io

    buf = io.BytesIO()
    img.save(buf, format="PPM")  # uncompressed: fastest to encode/decode
    env = dict(os.environ, OMP_THREAD_LIMIT="1")
    try:
        p = subprocess.run(
            [exe, "stdin", "stdout", "--psm", "3", "-l", "eng", "tsv"],
            input=buf.getvalue(),
            capture_output=True,
            timeout=TESSERACT_TIMEOUT,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise OCRError("tesseract failed to run: %s" % e) from e
    if p.returncode != 0:
        raise OCRError(
            "tesseract exited %d: %s" % (p.returncode, p.stderr.decode(errors="replace").strip()[:300])
        )
    rows = p.stdout.decode("utf-8", errors="replace").splitlines()
    if not rows or not rows[0].startswith("level"):
        raise OCRError("tesseract produced no TSV output")
    words = []
    for r in rows[1:]:
        c = r.split("\t")
        if len(c) < 12 or c[0] != "5":
            continue
        text = c[11].strip()
        if not text:
            continue
        words.append(
            dict(
                key=(int(c[2]), int(c[3]), int(c[4])),
                x=int(c[6]), y=int(c[7]), w=int(c[8]), h=int(c[9]),
                conf=float(c[10]), text=text,
            )
        )
    return words


def _row_profile(g: Image.Image) -> List[float]:
    """Mean edge strength of every pixel row of grayscale ``g`` (0 ⇒ blank)."""
    from PIL import ImageFilter

    small = g.resize((max(3, g.width // 4), g.height), Image.BOX)
    e = small.filter(ImageFilter.FIND_EDGES)
    e = e.crop((1, 0, e.width - 1, e.height))  # FIND_EDGES lights up the border
    return list(e.resize((1, e.height), Image.BOX).tobytes())


def _blank_rows(prof: List[float]) -> List[bool]:
    return [v < 0.5 for v in prof]


def text_line_height(blank: List[bool]) -> Optional[float]:
    """Median height of the non-blank row runs (≈ text line height)."""
    runs, n = [], 0
    for b in blank + [True]:
        if not b:
            n += 1
        elif n:
            runs.append(n)
            n = 0
    runs = [r for r in runs if r >= 6]
    if not runs:
        return None
    runs.sort()
    return float(runs[len(runs) // 2])


def plan_bands(blank: List[bool], core: int, overlap: int = BAND_OVERLAP):
    """Split rows into bands ``(core_start, core_end, top, bottom)``.

    Preferred cut points are blank rows (between text lines) within ±50 % of
    the target band height; such edges need no overlap.  Where no blank row
    exists the band edge gets ``overlap`` px of context on both sides and
    words are attributed by their vertical centre."""
    H = len(blank)
    if H <= core * 1.5:
        return [(0, H, 0, H)]
    cuts, gap_cut, y = [0], {0: True}, 0
    while H - y > core * 1.5:
        target = y + core
        lo, hi = y + core // 2, min(H - core // 2, y + core + core // 2)
        best = None
        for c in range(max(lo, 1), min(hi, H - 1)):
            if blank[c - 1] and blank[c] and blank[c + 1]:
                if best is None or abs(c - target) < abs(best - target):
                    best = c
        cut = target if best is None else best
        cuts.append(cut)
        gap_cut[cut] = best is not None
        y = cut
    cuts.append(H)
    gap_cut[H] = True
    return [
        (a, b, max(0, a - (2 if gap_cut[a] else overlap)), min(H, b + (2 if gap_cut[b] else overlap)))
        for a, b in zip(cuts, cuts[1:])
    ]


TARGET_LINE_PX = int(os.environ.get("VCC_TARGET_LINE_PX", "26"))  # downscale text taller than this
MIN_SCALE = 0.5
BANDS_PER_CPU = int(os.environ.get("VCC_BANDS_PER_CPU", "2"))


def ocr_tesseract(img: Image.Image, workers: Optional[int] = None) -> List[Line]:
    exe = _tesseract_bin()
    W, H = img.size
    g = img.convert("L")
    blank = _blank_rows(_row_profile(g))
    lh = text_line_height(blank)
    scale = 1.0
    if lh and lh > TARGET_LINE_PX * 1.25:
        scale = max(MIN_SCALE, TARGET_LINE_PX / lh)
    if scale != 1.0:
        g = g.resize((max(1, round(W * scale)), max(1, round(H * scale))), Image.LANCZOS)
        blank = _blank_rows(_row_profile(g))
    cpus = workers or effective_cpus()
    # ~2 bands per usable CPU, but no band thinner than ~4 text lines
    core = max(int((lh or 30) * scale * 4), BAND_CORE, -(-g.height // (BANDS_PER_CPU * cpus)))
    bands = plan_bands(blank, core, overlap=max(BAND_OVERLAP, int((lh or 30) * scale * 2.5)))
    inv = 1.0 / scale

    def job(b):
        cs, ce, top, bot = b
        crop = _maybe_invert(g.crop((0, top, g.width, bot)))
        out = []
        for d in _run_tesseract(crop, exe):
            d["y"] += top
            if cs <= d["y"] + d["h"] / 2 < ce:
                if scale != 1.0:  # back to input-image pixels (round outward)
                    x0, y0 = int(d["x"] * inv), int(d["y"] * inv)
                    d["w"] = int((d["x"] + d["w"]) * inv + 1) - x0
                    d["h"] = int((d["y"] + d["h"]) * inv + 1) - y0
                    d["x"], d["y"] = x0, y0
                out.append(d)
        return out

    if len(bands) == 1:
        results = [job(bands[0])]
    else:
        with cf.ThreadPoolExecutor(max_workers=min(len(bands), cpus)) as ex:
            results = list(ex.map(job, bands))  # re-raises OCRError

    lines: List[Line] = []
    for words in results:
        by_key: dict = {}
        for d in words:
            by_key.setdefault(d["key"], []).append(Word(d["text"], d["x"], d["y"], d["w"], d["h"], d["conf"]))
        for key in sorted(by_key):
            lines.append(Line(sorted(by_key[key], key=lambda w: w.x)))
    return lines


# ---------------------------------------------------------------------------
# Apple Vision backend (macOS) via the compiled Swift helper
# ---------------------------------------------------------------------------
def helper_path() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    cand = os.environ.get("VCC_HELPER") or os.path.join(os.path.dirname(here), "macos", "vcc-helper")
    if not os.path.exists(cand):
        raise OCRError("Vision helper not built: %s (run macos/install.sh)" % cand)
    return cand


def parse_vision_json(data: str, width: int, height: int) -> List[Line]:
    """Parse the helper's JSON: {"lines":[{"words":[{"text","x","y","w","h"}]}]}
    with *normalised* (0..1, top-left origin) coordinates."""
    try:
        obj = json.loads(data)
        lines = []
        for ln in obj["lines"]:
            words = []
            for w in ln["words"]:
                words.append(
                    Word(
                        str(w["text"]),
                        int(round(float(w["x"]) * width)),
                        int(round(float(w["y"]) * height)),
                        int(round(float(w["w"]) * width)) + 1,
                        int(round(float(w["h"]) * height)) + 1,
                        float(w.get("conf", -1)),
                    )
                )
            if words:
                lines.append(Line(words))
        return lines
    except (ValueError, KeyError, TypeError) as e:
        raise OCRError("bad output from Vision helper: %s" % e) from e


def ocr_vision(path: str, img: Image.Image) -> List[Line]:
    exe = helper_path()
    try:
        p = subprocess.run([exe, "ocr", path], capture_output=True, timeout=TESSERACT_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise OCRError("Vision helper failed to run: %s" % e) from e
    if p.returncode != 0:
        raise OCRError("Vision helper exited %d: %s" % (p.returncode, p.stderr.decode(errors="replace")[:300]))
    return parse_vision_json(p.stdout.decode("utf-8", errors="replace"), *img.size)


def default_backend() -> str:
    env = os.environ.get("VCC_OCR")
    if env:
        return env
    return "vision" if sys.platform == "darwin" else "tesseract"


def ocr(path: str, img: Image.Image, backend: Optional[str] = None) -> List[Line]:
    backend = backend or default_backend()
    if backend == "tesseract":
        return ocr_tesseract(img)
    if backend == "vision":
        return ocr_vision(path, img)
    raise OCRError("unknown OCR backend %r" % backend)
