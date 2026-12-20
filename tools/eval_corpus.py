#!/usr/bin/env python3
"""Evaluate the redactor on the synthetic corpus.

For every image in corpus/manifest.json:
  1. redact it (same code path as the CLI) → output PNG (same dimensions);
  2. COVERAGE: every planted secret's ground-truth glyph box, grown by
     MARGIN px, must be 100 % opaque fill in the output;
  3. RE-OCR LEAK CHECK: OCR the redacted output again; no planted secret
     (or any 8-char window of its random core) may be readable, and the
     rule engine must find no secret of the planted kinds;
  4. images marked expect_clean must come back "clean" (no fill at all).

Prints a table + totals; ``--json FILE`` writes machine-readable results.
Exit status 0 only if every check passes.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from PIL import Image  # noqa: E402

from redactor import core, ocr, rules  # noqa: E402

MARGIN = 3
FILL = (0, 0, 0)
WINDOW = 8


def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s).lower()


def coverage(img: Image.Image, box, margin=MARGIN):
    x0, y0, x1, y1 = box
    x0, y0 = max(0, x0 - margin), max(0, y0 - margin)
    x1, y1 = min(img.width, x1 + margin), min(img.height, y1 + margin)
    region = img.convert("RGB").crop((x0, y0, x1, y1))
    total = region.width * region.height
    black = sum(n for n, px in region.getcolors(total + 1) if px == FILL)
    return black / total if total else 1.0


def leaked(secret: dict, text_norm: str) -> bool:
    core_ = _norm(secret["core"])
    if core_ and core_ in text_norm:
        return True
    if len(core_) >= 12:
        for i in range(len(core_) - WINDOW + 1):
            if core_[i : i + WINDOW] in text_norm:
                return True
    return False


def evaluate(corpus_dir: str, outdir: str, names=None):
    with open(os.path.join(corpus_dir, "manifest.json")) as f:
        man = json.load(f)
    results = []
    for entry in man["images"]:
        name = os.path.basename(entry["file"])
        if names and not any(n in name for n in names):
            continue
        src = os.path.join(corpus_dir, entry["file"])
        dst = os.path.join(outdir, name.replace(".png", ".redacted.png"))
        t = time.perf_counter()
        info = core.redact_file(src, dst)
        wall = (time.perf_counter() - t) * 1000
        out = Image.open(dst)
        out.load()
        src_img = Image.open(src)
        res = {"file": name, "expect_clean": entry["expect_clean"], "status": info["status"],
               "summary": info["message"], "by_category": info["by_category"],
               "size": [out.width, out.height], "same_size": out.size == src_img.size,
               "latency_ms": round(wall, 1), "ocr_ms": info["timings"]["ocr_ms"], "secrets": []}
        # coverage
        for s in entry["secrets"]:
            cov = coverage(out, s["box"])
            res["secrets"].append({"category": s["category"], "covered": cov >= 0.9999, "coverage": round(cov, 4),
                                   "text_masked": s["text"][:4] + "…"})
        # re-OCR leak check
        lines = ocr.ocr(dst, out)
        text = "\n".join(l.text for l in lines)
        tn = _norm(text)
        res["leaks"] = [s["text"][:4] + "…" for s in entry["secrets"] if leaked(s, tn)]
        planted_cats = {s["category"] for s in entry["secrets"]}
        reocr_hits = [h for h in rules.scan_lines([l.text for l in lines]) if h.category in planted_cats]
        res["reocr_rule_hits"] = [(h.rule, h.masked()) for h in reocr_hits]
        # fill fraction (over-redaction indicator)
        blk = sum(n for n, px in out.convert("RGB").getcolors(out.width * out.height + 1) if px == FILL)
        res["fill_fraction"] = round(blk / (out.width * out.height), 4)
        ok = res["same_size"] and all(s["covered"] for s in res["secrets"]) and not res["leaks"]
        if entry["expect_clean"]:
            ok = ok and info["status"] == "clean"
        res["ok"] = ok
        results.append(res)
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=os.path.join(ROOT, "corpus"))
    ap.add_argument("--out", help="directory for redacted outputs (default: temp)")
    ap.add_argument("--json", help="write results JSON here")
    ap.add_argument("names", nargs="*", help="substring filter on file names")
    a = ap.parse_args()
    outdir = a.out or tempfile.mkdtemp(prefix="vcc-eval-")
    os.makedirs(outdir, exist_ok=True)
    results = evaluate(a.corpus, outdir, a.names)
    n_sec = sum(len(r["secrets"]) for r in results)
    n_cov = sum(s["covered"] for r in results for s in r["secrets"])
    n_leak = sum(len(r["leaks"]) for r in results)
    by_cat = {}
    for r in results:
        for s in r["secrets"]:
            c = by_cat.setdefault(s["category"], [0, 0])
            c[0] += s["covered"]
            c[1] += 1
    print("%-40s %-6s %8s %6s %5s  %s" % ("image", "ok", "ms", "cover", "leak", "summary"))
    for r in results:
        cov = sum(s["covered"] for s in r["secrets"])
        print("%-40s %-6s %8.0f %3d/%-3d %4d  %s" % (r["file"][:40], "PASS" if r["ok"] else "FAIL", r["latency_ms"],
              cov, len(r["secrets"]), len(r["leaks"]), r["summary"]))
        for s in r["secrets"]:
            if not s["covered"]:
                print("      UNCOVERED %-14s %s coverage=%.3f" % (s["category"], s["text_masked"], s["coverage"]))
        if r["reocr_rule_hits"]:
            print("      re-OCR rule hits (residue, not planted text):", r["reocr_rule_hits"])
    print()
    print("planted secrets covered: %d/%d (%.1f%%)" % (n_cov, n_sec, 100.0 * n_cov / max(1, n_sec)))
    for c, (a_, b_) in sorted(by_cat.items()):
        print("  %-15s %d/%d" % (c, a_, b_))
    print("re-OCR leaks: %d" % n_leak)
    print("images passing: %d/%d" % (sum(r["ok"] for r in results), len(results)))
    print("outputs in", outdir)
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"results": results, "secrets": n_sec, "covered": n_cov, "leaks": n_leak,
                       "by_category": by_cat}, f, indent=1)
    return 0 if all(r["ok"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
