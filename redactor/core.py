"""Image → redacted image.

Pipeline: OCR (words with pixel boxes) → rule engine on two line views
(OCR reading-order lines *and* geometric rows built from word positions, so
"KEY:" and its value still meet when the OCR splits them into different
blocks) → character spans mapped back to word boxes → opaque fill with a
margin.  Fail closed: any OCR error raises and nothing is written.
"""
from __future__ import annotations

import os
import tempfile
import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from PIL import Image, ImageDraw, ImageFilter

from . import ocr as ocr_mod
from . import rules
from .ocr import Line, OCRError, Word

FILL = (0, 0, 0)
Rect = Tuple[int, int, int, int]  # x0, y0, x1, y1 (inclusive-exclusive)

# Fail closed when OCR returns nothing for an image that clearly has detail
# (mean edge strength above this, 0..255 scale).
BLIND_OCR_EDGE_THRESHOLD = float(os.environ.get("VCC_BLIND_EDGE", "6.0"))

_TOKENISH = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-+/=.")


@dataclass
class Item:
    rule: str
    category: str
    masked: str
    box: Rect

    def as_dict(self):
        return {"rule": self.rule, "category": self.category, "masked": self.masked, "box": list(self.box)}


@dataclass
class Result:
    width: int
    height: int
    words: int
    hits: List[rules.Hit]
    items: List[Item]
    rects: List[Rect]
    summary: dict
    timings: dict = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# line views
# ---------------------------------------------------------------------------
def geometric_rows(lines: List[Line]) -> List[Line]:
    """Regroup all words into visual rows by vertical centre, left→right.

    A word joins the current row when its centre is within half a text
    height of the row's centre line.  Abnormally tall boxes (box-drawing
    glyphs, OCR junk spanning several lines) form their own rows so they
    cannot chain separate lines together."""
    words = [w for ln in lines for w in ln.words]
    if not words:
        return []
    hs = sorted(w.h for w in words)
    med = hs[len(hs) // 2]
    normal = sorted((w for w in words if w.h <= 2.2 * med), key=lambda w: (w.cy, w.x))
    rows: List[List[Word]] = []
    centres: List[float] = []
    for w in normal:
        if rows and abs(w.cy - centres[-1]) <= 0.5 * med:
            rows[-1].append(w)
            centres[-1] = sum(x.cy for x in rows[-1]) / len(rows[-1])
            continue
        rows.append([w])
        centres.append(w.cy)
    rows.extend([w] for w in words if w.h > 2.2 * med)
    return [Line(sorted(r, key=lambda w: w.x)) for r in rows]


# ---------------------------------------------------------------------------
# span → boxes
# ---------------------------------------------------------------------------
def _looks_tokenish(text: str) -> bool:
    t = text.strip(".,;:'\"()[]{}<>")
    if 0 < len(t) <= 3:
        return True  # short OCR fragment of a split token ("sk-", "PF")
    if len(t) < 4 or any(ch.isspace() for ch in t):
        return False
    return any(ch.isdigit() for ch in t) or (any(ch.isupper() for ch in t[1:]) and any(ch.islower() for ch in t))


def _adjacent(a: Word, b: Word) -> bool:
    """b directly follows a with at most ~one character of gap."""
    gap = b.x - (a.x + a.w)
    return gap <= 0.8 * max(a.h, b.h)


def _span_words(line: Line, start: int, end: int, category: str = "") -> List[Word]:
    spans = list(line.word_spans())
    picked = [i for i, (s, e, _) in enumerate(spans) if s < end and e > start]
    if not picked or category == "private_key":
        return [spans[i][2] for i in picked]
    # OCR sometimes inserts spaces inside a token ("sk- PF ozUQ…",
    # "localhost :3000"); swallow adjacent token-looking fragments.
    i = picked[-1]
    while i + 1 < len(spans) and _adjacent(spans[i][2], spans[i + 1][2]) and _looks_tokenish(spans[i + 1][2].text):
        i += 1
        picked.append(i)
    i = picked[0]
    while i - 1 >= 0 and _adjacent(spans[i - 1][2], spans[i][2]) and (
        _looks_tokenish(spans[i - 1][2].text)
        or (category == "email" and spans[i - 1][2].text.islower())  # "olivia brown@…"
    ):
        i -= 1
        picked.insert(0, i)
    return [spans[i][2] for i in picked]


def _union(words: List[Word]) -> Rect:
    return (
        min(w.x for w in words),
        min(w.y for w in words),
        max(w.x + w.w for w in words),
        max(w.y + w.h for w in words),
    )


def _pad(r: Rect, m: int, W: int, H: int) -> Rect:
    return (max(0, r[0] - m), max(0, r[1] - m), min(W, r[2] + m), min(H, r[3] + m))


def margin_for(words: List[Word]) -> int:
    hs = sorted(w.h for w in words)
    med = hs[len(hs) // 2] if hs else 20
    return max(6, int(round(0.35 * med)))


# ---------------------------------------------------------------------------
# main entry points
# ---------------------------------------------------------------------------
def find_redactions(lines: List[Line], W: int, H: int):
    views = [lines, geometric_rows(lines)]
    all_hits: List[rules.Hit] = []
    items: List[Item] = []
    rects: List[Rect] = []
    seen = set()
    for view_idx, view in enumerate(views):
        hits = rules.scan_lines([ln.text for ln in view])
        if view_idx == 0:
            all_hits = hits
        for h in hits:
            ws = _span_words(view[h.line], h.start, h.end, h.category)
            if not ws:
                continue
            r = _pad(_union(ws), margin_for(ws), W, H)
            key = (r, h.category)
            if key in seen:
                continue
            seen.add(key)
            rects.append(r)
            if view_idx == 0 or not any(_contains(x.box, r) for x in items):
                items.append(Item(h.rule, h.category, h.masked(), r))
            if view_idx == 1 and not any(_overlaps(r, x.box) for x in items[:-1]):
                all_hits.append(h)  # found only in the geometric view
    rects.extend(_private_key_blocks(views[1], all_hits_pk(views[1]), W, H))
    return all_hits, items, rects


def all_hits_pk(rows: List[Line]):
    return [h for h in rules.scan_lines([ln.text for ln in rows]) if h.category == "private_key"]


def _private_key_blocks(rows: List[Line], pk_hits, W: int, H: int) -> List[Rect]:
    """One rect over each private-key block: from the BEGIN line through the
    last key line plus one extra line height (OCR often drops the dashed
    END line), spanning the widest line of the block."""
    out: List[Rect] = []
    idx = sorted({h.line for h in pk_hits})
    groups: List[List[int]] = []
    for i in idx:
        if groups and i - groups[-1][-1] <= 2:
            groups[-1].append(i)
        else:
            groups.append([i])
    for g in groups:
        ws = [w for i in g for w in rows[i].words]
        if not ws:
            continue
        x0, y0, x1, y1 = _union(ws)
        lh = max(w.h for w in ws)
        pitch = (y1 - y0) / max(1, len(g) - 1) if len(g) > 1 else lh * 1.6
        out.append(_pad((x0, y0, x1, int(y1 + pitch * 1.2)), margin_for(ws), W, H))
    return out


def _overlaps(a: Rect, b: Rect) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


def _same_row(a: Rect, b: Rect) -> bool:
    ov = min(a[3], b[3]) - max(a[1], b[1])
    return ov > 0.6 * min(a[3] - a[1], b[3] - b[1])


def _contains(a: Rect, b: Rect) -> bool:
    return a[0] <= b[0] and a[1] <= b[1] and a[2] >= b[2] and a[3] >= b[3]


def _merge_items(items: List[Item]) -> List[Item]:
    """Collapse items whose boxes overlap into one (highest-priority category)."""
    prio = rules.CATEGORY_PRIORITY
    out: List[Item] = []
    for it in sorted(items, key=lambda i: prio.index(i.category)):
        for o in out:
            if _overlaps(o.box, it.box) and _same_row(o.box, it.box):
                o.box = (min(o.box[0], it.box[0]), min(o.box[1], it.box[1]),
                         max(o.box[2], it.box[2]), max(o.box[3], it.box[3]))
                break
        else:
            out.append(Item(it.rule, it.category, it.masked, it.box))
    # private-key lines stacked vertically form one item
    out.sort(key=lambda i: (i.box[1], i.box[0]))
    merged: List[Item] = []
    for it in out:
        prev = next((m for m in merged if m.category == "private_key"), None) if it.category == "private_key" else None
        if prev is not None and it.box[1] - prev.box[3] < (it.box[3] - it.box[1]) * 1.5:
            prev.box = (min(prev.box[0], it.box[0]), prev.box[1], max(prev.box[2], it.box[2]), it.box[3])
            continue
        merged.append(it)
    return merged


def _edge_strength(img: Image.Image) -> float:
    g = img.convert("L")
    if g.width > 800:
        g = g.resize((800, max(1, g.height * 800 // g.width)))
    e = g.filter(ImageFilter.FIND_EDGES)
    return float(e.resize((1, 1), Image.BOX).getpixel((0, 0)))


def redact(img: Image.Image, path: Optional[str] = None, backend: Optional[str] = None) -> Tuple[Image.Image, Result]:
    """Return (redacted image, result).  Raises OCRError (fail closed)."""
    t0 = time.perf_counter()
    W, H = img.size
    if path is None and (backend or ocr_mod.default_backend()) == "vision":
        fd, path = tempfile.mkstemp(suffix=".png")
        os.close(fd)
        img.save(path)
    lines = ocr_mod.ocr(path or "", img, backend)
    t1 = time.perf_counter()
    nwords = sum(len(l.words) for l in lines)
    warnings = []
    if nwords == 0:
        es = _edge_strength(img)
        if es > BLIND_OCR_EDGE_THRESHOLD:
            raise OCRError(
                "OCR read no text from an image with visible detail (edge %.1f) — refusing to pass it through" % es
            )
        warnings.append("no text detected")
    hits, items, rects = find_redactions(lines, W, H)
    items = _merge_items(items)
    out = img.copy()
    if out.mode not in ("RGB", "RGBA", "L"):
        out = out.convert("RGBA" if "A" in out.getbands() else "RGB")
    draw = ImageDraw.Draw(out)
    fill = {"RGB": FILL, "RGBA": FILL + (255,), "L": 0}[out.mode]
    for r in rects:
        draw.rectangle((r[0], r[1], r[2] - 1, r[3] - 1), fill=fill)
    t2 = time.perf_counter()
    counts = {}
    for it in items:
        counts[it.category] = counts.get(it.category, 0) + 1
    by_rule = {}
    for h in hits:
        by_rule[h.rule] = by_rule.get(h.rule, 0) + 1
    summary = {
        "total": len(items),
        "by_category": counts,
        "by_rule": by_rule,
        "message": rules.human_summary(counts),
    }
    res = Result(W, H, nwords, hits, items, rects, summary,
                 {"ocr_ms": round((t1 - t0) * 1000, 1), "redact_ms": round((t2 - t1) * 1000, 1),
                  "total_ms": round((t2 - t0) * 1000, 1)}, warnings)
    return out, res


def save_png_atomic(img: Image.Image, path: str) -> None:
    d = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(dir=d, suffix=".png.tmp")
    os.close(fd)
    try:
        img.save(tmp, format="PNG", compress_level=1)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def redact_file(src: str, dst: str, backend: Optional[str] = None) -> dict:
    """Redact ``src`` into ``dst``.  On OCR failure ``dst`` is removed (never
    left holding a stale or unredacted image) and OCRError propagates."""
    t0 = time.perf_counter()
    try:
        with Image.open(src) as im:
            im.load()
            img = im
        out, res = redact(img, src, backend)
    except BaseException:
        if os.path.exists(dst):
            os.unlink(dst)
        raise
    save_png_atomic(out, dst)
    res.timings["wall_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return {
        "status": "redacted" if res.items else "clean",
        "input": src,
        "output": dst,
        "width": res.width,
        "height": res.height,
        "backend": backend or ocr_mod.default_backend(),
        "words": res.words,
        **res.summary,
        "items": [i.as_dict() for i in res.items],
        "timings": res.timings,
        "warnings": res.warnings,
    }
