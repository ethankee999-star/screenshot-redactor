#!/usr/bin/env python3
"""Deterministic stress benchmark for redactor/entropy.py.

Measures
  * catch rate of random tokens per alphabet and length (exact-length
    tokens drawn uniformly from the alphabet, surrounded by spaces);
  * catch rate of real encodings of random bytes (base64 with ``=`` padding,
    URL-safe base64, hex) and of common "bypass" shapes (OCR-inserted space,
    separators, prefixes, punctuation, prose context);
  * false-positive rates on ordinary text:
      - prose: /usr/share/doc/*/copyright + /usr/share/common-licenses/*
        (never used to build the bigram table -> fully held out);
      - stdlib docstrings/comments, identifiers and code lines from the
        HELD-OUT 1-in-4 split of stdlib files (tools/build_bigrams.py builds
        the table from the other 3/4 only, so there is no file overlap);
  * runtime for a full screen of text.

Exit status is non-zero when a gated target is missed.  ``--json`` prints a
machine-readable report instead of the table.

    python3 bench/entropy_stress.py [--json] [--samples N] [--seed S] [-v]
"""
from __future__ import annotations

import argparse
import base64
import glob
import io
import json
import os
import random
import re
import string
import sys
import time
import tokenize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

from redactor.entropy import find_high_entropy  # noqa: E402
from build_bigrams import is_holdout, stdlib_files  # noqa: E402

B64 = string.ascii_uppercase + string.ascii_lowercase + string.digits
ALPHABETS = {
    # gated: the requirement ("base64 std / url-safe, hex lower / upper")
    "base64_std": B64 + "+/",
    "base64_url": B64 + "-_",
    "base62_alnum": B64,  # base64 tokens that happen to contain no symbol
    "hex_lower": "0123456789abcdef",
    "hex_upper": "0123456789ABCDEF",
    # reported + softer gate: other alphabets real tokens use
    "base32_upper": string.ascii_uppercase + "234567",
    "base36_lower": string.ascii_lowercase + string.digits,
    "base36_upper": string.ascii_uppercase + string.digits,
    "base58": "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
    # informational only: random letters of a single case
    "letters_lower": string.ascii_lowercase,
    "letters_upper": string.ascii_uppercase,
}
GATED = {"base64_std", "base64_url", "base62_alnum", "hex_lower", "hex_upper"}
SOFT = {"base32_upper", "base36_lower", "base36_upper", "base58"}
LENGTHS = [20, 24, 32, 40, 64, "20-80"]

CATCH_TARGET = 0.99        # per gated alphabet/length cell
SOFT_TARGET = 0.97         # per soft alphabet/length cell
BYPASS_TARGET = 0.97       # per bypass scenario
PROSE_WORD_FP_MAX = 0.0005  # distinct prose words flagged
IDENT_FP_MAX = 0.005        # distinct held-out identifiers flagged
SCREEN_MS_MAX = 50.0


def caught(token: str, ctx: str = " {} ") -> bool:
    """True if the reported spans cover every non-separator char of token."""
    text = ctx.format(token)
    off = text.index(token)
    spans = find_high_entropy(text)
    if not spans:
        return False
    for i, ch in enumerate(token):
        if ch == " ":
            continue
        p = off + i
        if not any(s <= p < e for s, e in spans):
            return False
    return True


def rand_token(r: random.Random, alpha: str, n: int) -> str:
    return "".join(r.choice(alpha) for _ in range(n))


def bench_alphabets(r, samples):
    out = {}
    for name, alpha in ALPHABETS.items():
        row = {}
        for L in LENGTHS:
            hit = 0
            misses = []
            for _ in range(samples):
                n = r.randint(20, 80) if L == "20-80" else L
                t = rand_token(r, alpha, n)
                if caught(t):
                    hit += 1
                elif len(misses) < 3:
                    misses.append(t)
            row[str(L)] = {"rate": hit / samples, "n": samples, "misses": misses}
        out[name] = row
    return out


def _ocr_space(r, t):
    i = r.randint(4, len(t) - 4)
    return t[:i] + " " + t[i:]


SCENARIOS = {
    # real encodings of random bytes (15..60 bytes => 20..80 chars, with padding)
    "b64_encoded_padded": lambda r: base64.b64encode(r.randbytes(r.randint(15, 60))).decode(),
    "b64url_encoded_padded": lambda r: base64.urlsafe_b64encode(r.randbytes(r.randint(15, 60))).decode(),
    "b64url_nopad": lambda r: base64.urlsafe_b64encode(r.randbytes(r.randint(15, 60))).decode().rstrip("="),
    "hex_encoded": lambda r: r.randbytes(r.randint(10, 40)).hex(),
    "hex_encoded_upper": lambda r: r.randbytes(r.randint(10, 40)).hex().upper(),
    "b32_encoded": lambda r: base64.b32encode(r.randbytes(r.randint(13, 40))).decode(),
    # shapes
    "prefixed_ghp": lambda r: "ghp_" + rand_token(r, B64, 36),
    "prefixed_word_nosep": lambda r: r.choice(["mySecret", "apiKey", "token", "Bearer"]) + rand_token(r, B64, 20),
    "uuid_like_hex_dashes": lambda r: "-".join(rand_token(r, "0123456789abcdef", k) for k in (8, 4, 4, 4, 12)),
    "hex_groups_of_8": lambda r: "-".join(rand_token(r, "0123456789abcdef", 8) for _ in range(4)),
    "b64_ocr_space": lambda r: _ocr_space(r, rand_token(r, ALPHABETS["base64_std"], r.randint(20, 48))),
    "hex_ocr_space": lambda r: _ocr_space(r, rand_token(r, "0123456789abcdef", r.randint(20, 48))),
    "b64_exact20_in_quotes": lambda r: rand_token(r, B64, 20),
}
SCENARIO_CTX = {
    "b64_exact20_in_quotes": ['"{}"', "'{}',", "({})", "token={};", "`{}`"],
    "_default": [" {} ", "key: {}", "Authorization: Bearer {}", "export API_KEY={}",
                 'secret = "{}"', "see {}.", "<{}>", "[{}]", "{}"],
}


def bench_scenarios(r, samples):
    out = {}
    for name, gen in SCENARIOS.items():
        ctxs = SCENARIO_CTX.get(name, SCENARIO_CTX["_default"])
        hit = 0
        misses = []
        for _ in range(samples):
            t = gen(r)
            if caught(t, r.choice(ctxs)):
                hit += 1
            elif len(misses) < 3:
                misses.append(t)
        out[name] = {"rate": hit / samples, "n": samples, "misses": misses}
    return out


# ---------------------------------------------------------------- FP corpora

def prose_lines():
    paths = sorted(glob.glob("/usr/share/doc/*/copyright")) + sorted(
        glob.glob("/usr/share/common-licenses/*"))
    seen = set()
    lines = []
    for p in paths:
        if os.path.isdir(p):
            continue
        try:
            with open(p, errors="ignore") as fh:
                for ln in fh:
                    ln = ln.strip()
                    if len(ln) >= 20 and ln not in seen and sum(c.isalpha() for c in ln) > len(ln) // 2:
                        seen.add(ln)
                        lines.append(ln)
        except OSError:
            pass
    return paths, lines


def heldout_python():
    """Docstring/comment lines, identifiers and code lines from held-out stdlib files."""
    files = [p for p in stdlib_files() if is_holdout(p)]
    doc, idents, code = [], set(), []
    for p in files:
        try:
            with open(p, "rb") as fh:
                src = fh.read()
            toks = list(tokenize.tokenize(io.BytesIO(src).readline))
        except (OSError, SyntaxError, tokenize.TokenError, UnicodeDecodeError):
            continue
        for tok in toks:
            if tok.type == tokenize.NAME:
                idents.add(tok.string)
            elif tok.type == tokenize.COMMENT:
                doc.append(tok.string.lstrip("#").strip())
            elif tok.type == tokenize.STRING and tok.string.count(" ") >= 3:
                body = tok.string
                for ln in body.splitlines():
                    doc.append(ln.strip())
        for ln in src.decode("utf-8", "ignore").splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                code.append(ln)
    doc = [d for d in doc if len(d) >= 20]
    return files, doc, sorted(idents), code


_URLISH = re.compile(r"://|@|www\.|\.(?:com|org|net|html?)\b|/\S+/|\b[0-9a-fA-F]{20,}\b")
_WORD_STRIP = "\"'`()[]{}<>.,;:!?*"


def words_of(lines):
    out = set()
    for ln in lines:
        for w in ln.split():
            w = w.strip(_WORD_STRIP)
            if w and re.fullmatch(r"[A-Za-z][A-Za-z'\-]*", w):
                out.add(w)
    return sorted(out)


def fp_rate(items):
    flagged = [x for x in items if find_high_entropy(x)]
    return flagged, (len(flagged) / len(items) if items else 0.0)


def bench_fp(ppaths, plines, hfiles, doc, idents, code):
    res = {}
    stdlib = os.path.dirname(os.__file__)
    paths = [p for p in hfiles] + [os.path.relpath(p, stdlib) for p in hfiles]

    pwords = words_of(plines) + words_of(doc)
    pwords = sorted(set(pwords))
    long_words = [w for w in pwords if len(w) >= 15]
    clean_prose = [ln for ln in plines if not _URLISH.search(ln)]
    clean_doc = [ln for ln in doc if not _URLISH.search(ln)]
    long_idents = [i for i in idents if len(i) >= 20]

    for key, items, note in [
        ("prose_words_distinct", pwords, "distinct words (prose + held-out docstrings)"),
        ("prose_words_len15plus", long_words, "distinct words with >= 15 letters"),
        ("prose_lines_doc", plines, "/usr/share/doc copyright + common-licenses lines (raw)"),
        ("prose_lines_doc_no_url", clean_prose, "same, minus lines with URLs/emails/paths/hex"),
        ("docstring_lines_heldout", doc, "held-out stdlib docstring/comment lines (raw)"),
        ("docstring_lines_heldout_no_url", clean_doc, "same, minus URL/email/path/hex lines"),
        ("identifiers_heldout", idents, "distinct NAME tokens, held-out stdlib"),
        ("identifiers_heldout_len20plus", long_idents, "distinct NAME tokens >= 20 chars"),
        ("file_paths_heldout", paths, "held-out stdlib file paths, absolute + relative"),
        ("code_lines_heldout", code, "held-out stdlib code lines (raw; contains real hashes/b64)"),
    ]:
        flagged, rate = fp_rate(items)
        res[key] = {"rate": rate, "n": len(items), "flagged": len(flagged),
                    "examples": flagged[:8], "note": note}
    res["_corpus"] = {"prose_files": len(ppaths), "heldout_py_files": len(hfiles)}
    return res


def _clear_caches():
    import redactor.entropy as E
    for obj in vars(E).values():
        if hasattr(obj, "cache_clear"):
            obj.cache_clear()


def _time_screen(lines, reps=10):
    """Worst of a cold pass (caches cleared) and the warm average."""
    _clear_caches()
    t0 = time.perf_counter()
    for ln in lines:
        find_high_entropy(ln)
    cold = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    for _ in range(reps):
        for ln in lines:
            find_high_entropy(ln)
    return max(cold, (time.perf_counter() - t0) * 1000 / reps)


def bench_speed(code_lines):
    """ms per 'screen' of 60 lines: real dense code, and an adversarial mix."""
    r = random.Random(7)
    dense = sorted(code_lines, key=len, reverse=True)[:60]
    dense = [ln[:200] for ln in dense]
    adv_templates = [
        lambda: " ".join(f"v{i}ab" for i in range(40)),                      # glue chains
        lambda: " ".join(f"item{i}X" for i in range(30)),
        lambda: " ".join(str(r.randint(100, 99999)) for _ in range(40)),
        lambda: "getElementById" * 12,                                        # long windows
        lambda: "".join(r.choice(string.ascii_lowercase + "_") for _ in range(160)),
        lambda: " ".join(rand_token(r, B64, 40) for _ in range(4)),           # real tokens
    ]
    adversarial = [adv_templates[i % len(adv_templates)]() for i in range(60)]
    return {
        "dense_code_ms": _time_screen(dense),
        "dense_code_chars": sum(map(len, dense)),
        "adversarial_ms": _time_screen(adversarial),
        "adversarial_chars": sum(map(len, adversarial)),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--samples", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=20261220)
    ap.add_argument("-v", "--verbose", action="store_true", help="show misses / FP examples")
    a = ap.parse_args(argv)

    r = random.Random(a.seed)
    ppaths, plines = prose_lines()
    hfiles, doc, idents, code = heldout_python()
    report = {
        "seed": a.seed,
        "samples": a.samples,
        "alphabets": bench_alphabets(r, a.samples),
        "scenarios": bench_scenarios(r, a.samples),
        "false_positives": bench_fp(ppaths, plines, hfiles, doc, idents, code),
        "speed": bench_speed(code),
    }

    failures = []
    for name, row in report["alphabets"].items():
        target = CATCH_TARGET if name in GATED else SOFT_TARGET if name in SOFT else None
        if target is None:
            continue
        for L, cell in row.items():
            if cell["rate"] < target:
                failures.append(f"catch {name}@{L} = {cell['rate']:.4f} < {target}")
    for name, cell in report["scenarios"].items():
        if cell["rate"] < BYPASS_TARGET:
            failures.append(f"scenario {name} = {cell['rate']:.4f} < {BYPASS_TARGET}")
    fp = report["false_positives"]
    if fp["prose_words_distinct"]["rate"] > PROSE_WORD_FP_MAX:
        failures.append(f"prose word FP {fp['prose_words_distinct']['rate']:.5f} > {PROSE_WORD_FP_MAX}")
    if fp["prose_words_len15plus"]["rate"] > PROSE_WORD_FP_MAX:
        failures.append(f"long-word FP {fp['prose_words_len15plus']['rate']:.5f} > {PROSE_WORD_FP_MAX}")
    if fp["identifiers_heldout"]["rate"] > IDENT_FP_MAX:
        failures.append(f"identifier FP {fp['identifiers_heldout']['rate']:.5f} > {IDENT_FP_MAX}")
    for k in ("dense_code_ms", "adversarial_ms"):
        if report["speed"][k] > SCREEN_MS_MAX:
            failures.append(f"speed {k} {report['speed'][k]:.1f} ms > {SCREEN_MS_MAX}")
    report["failures"] = failures

    if a.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"seed={a.seed} samples/cell={a.samples}\n")
        hdr = "alphabet".ljust(15) + "".join(str(L).rjust(9) for L in LENGTHS)
        print("CATCH RATE (random tokens, exact length)\n" + hdr)
        for name, row in report["alphabets"].items():
            tag = "*" if name in GATED else "~" if name in SOFT else " "
            print((tag + name).ljust(15) + "".join(f"{row[str(L)]['rate']:9.4f}" for L in LENGTHS))
            if a.verbose:
                for L in LENGTHS:
                    if row[str(L)]["misses"]:
                        print("    miss", L, row[str(L)]["misses"])
        print(f"  (* gated >= {CATCH_TARGET}, ~ gated >= {SOFT_TARGET}, others informational)\n")
        print(f"CATCH RATE (encodings / bypass shapes, gated >= {BYPASS_TARGET})")
        for name, cell in report["scenarios"].items():
            print(f"  {name:24s} {cell['rate']:.4f}  (n={cell['n']})")
            if a.verbose and cell["misses"]:
                print("    miss", cell["misses"])
        print("\nFALSE POSITIVES")
        for name, cell in fp.items():
            if name.startswith("_"):
                continue
            print(f"  {name:32s} {cell['rate']*100:8.4f}%  {cell['flagged']:5d}/{cell['n']:<7d} {cell['note']}")
            if a.verbose and cell["examples"]:
                for ex in cell["examples"]:
                    print("      ", ex[:140])
        print(f"  corpus: {fp['_corpus']}")
        sp = report["speed"]
        print(f"\nSPEED (60-line screen, gated <= {SCREEN_MS_MAX} ms)\n"
              f"  dense real code   {sp['dense_code_ms']:6.2f} ms  ({sp['dense_code_chars']} chars)\n"
              f"  adversarial mix   {sp['adversarial_ms']:6.2f} ms  ({sp['adversarial_chars']} chars)")
        print("\nRESULT:", "PASS" if not failures else "FAIL")
        for f in failures:
            print("  -", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
