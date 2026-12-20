"""High-entropy token detector.

Goal: flag random-looking strings of 20+ characters drawn from the base64
(standard or URL-safe), hex (either case), base32/base36/base58 alphabets,
while leaving ordinary prose, long English words, code identifiers and file
paths alone.  Bias: over-redacting is acceptable, missing a secret is not.

Approach (deliberately simple, deterministic, no dictionary needed):

1. Candidate runs: maximal runs of ``[A-Za-z0-9+/_-]`` with length >= 20
   (plus up to 6 ``=`` of base64/base32 padding; an inner ``=`` splits
   ``NAME=value``).  Each run is evaluated whole (unless it is path-like,
   see below), and also split on the separators ``/ _ - + =`` so that
   ``my-service-<random>`` still trips on the random part.  Separator-free
   pieces longer than 20 are additionally scanned with 20-char windows, so a
   random tail glued to a word (``BearerXq7Lm2...``) is still caught; windows
   that are almost all word-like segments are skipped via prefix sums, so
   long camelCase names stay cheap.  If anything qualifies, the *whole run*
   is reported (over-redact).
   Path-like runs (``simd/x86_64/jidctint-sse2``: every '/' component is
   single-case or made of words, no '+') are judged per component only;
   random base64 containing '/' has mixed-case random components.
2. OCR noise: OCR often inserts a space inside a long token.  Consecutive
   "token-like" fragments separated by one space (or an em/en dash or middle
   dot) are glued (up to MAX_CHAIN_FRAGMENTS) and re-evaluated; if the glued
   string qualifies the whole chain is reported.  A fragment is token-like
   when it carries digits or ``+``, random-looking case changes, or is a
   lower/upper-case non-word letter run of >= 5; plain, Title-case,
   hyphenated or camelCase words never are, so prose is not glued; nor are
   dates / versions / IPs (digits + separators).  Chains that are all
   digits (years, numbers) are ignored.  A short non-word
   fragment right next to a reported span is absorbed into it (OCR split
   near one end of a token).  "." and "," are *not* treated as gaps: code
   like ``a.b_c2, d.e3`` would chain far too easily.
3. A piece of length >= 20 qualifies when it is not a short repeating unit
   or an alphabet run (``abcdef…``, ``0123…``) and:
   * hex alphabet only (``[0-9a-fA-F]``): Shannon entropy >= HEX_MIN_ENTROPY.
     Long hex strings (and 20+ digit numbers) never occur in prose.
   * letters of a single case only: entropy >= B64_MIN_ENTROPY and >=
     SINGLE_CASE_BAD_BIGRAMS of its letter bigrams are implausible in English
     (random a-z ~50 %, English ~5 %).  Catches ~82 % at 20 chars, ~98 % at
     40; such tokens are outside the base64/hex requirement.
   * otherwise (base64-ish alphabet): at least two character classes
     (upper/lower/digit/symbol), entropy >= B64_MIN_ENTROPY, and any of
       - low "word fraction": the share of characters inside pronounceable,
         word-like segments after camelCase/snake_case splitting (a segment
         is word-like when it has a sane vowel ratio and its letter bigrams
         are common English bigrams).  Limit 0.5, relaxed to 0.7 when upper,
         lower and digits are all present.  Separators and short non-word
         pieces between separators (``_svn_``, ``_ipv4_``, ``-14``) are
         neutral abbreviations;
       - >= 25 % implausible letter bigrams;
       - dense letter/digit interleaving (>= DIGIT_SWITCH_DENSITY switches
         per char, e.g. base36/base32 ``fo7alu4opu76o2vrodex``); identifiers
         carry digits in one or two runs (``sha256``, ``ipv4``).

Known limits: a 20-char token that OCR splits into >= 5 pieces, or whose
fragments look like plain words, is not re-glued; contrived tokens that are
mostly English (``wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY``, the AWS docs
example) are not flagged.

Thresholds were chosen with ``bench/entropy_stress.py`` (seeded; reports
catch rate per alphabet/length and FP rates on held-out prose/code; the
bigram table is built by tools/build_bigrams.py from the non-held-out 3/4 of
the stdlib only).
"""
from __future__ import annotations

import math
import re
from collections import Counter
from functools import lru_cache
from typing import List, Tuple

MIN_LEN = 20
HEX_MIN_ENTROPY = 2.5
B64_MIN_ENTROPY = 3.0
MAX_WORD_FRACTION = 0.5          # 2 character classes (e.g. lower+digit)
MAX_WORD_FRACTION_MIXED = 0.7    # upper + lower + digit all present
MIN_BAD_BIGRAM_RATIO = 0.25      # share of implausible letter bigrams
SINGLE_CASE_BAD_BIGRAMS = 0.4    # same, for single-case letter-only pieces
DIGIT_SWITCH_DENSITY = 0.2       # letter<->digit switches per character
WINDOW_STRIDE = 2
WINDOW_MAX_COVERED = 16          # skip windows with > 16/20 word-like chars
WINDOW_MIN_STRETCH = 6           # ... or without a 6-char non-word stretch
MAX_CHAIN_FRAGMENTS = 4          # OCR splits a token into a few pieces only
MAX_CHAIN_CHARS = 160
MIN_FRAGMENT = 3                 # shortest OCR fragment that may be glued

_RUN_RE = re.compile(r"[A-Za-z0-9+/_\-]{%d,}={0,6}" % MIN_LEN)
_FRAG_RE = re.compile(r"[A-Za-z0-9+/_\-]+={0,6}")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
_SPLIT_RE = re.compile(r"[/_\-+=]+")
_SEG_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+|.")
_SHORT_ABBREV_RE = re.compile(
    r"(?:^|(?<=[/_\-+=]))(?=[A-Za-z0-9])(?:[a-z]{0,5}|[A-Z]{1,5}[a-z]?)[0-9]{0,4}(?=[/_\-+=]|$)"
)
_CASE_MIX_RE = re.compile(r"[a-z][A-Z]|[A-Z]{2}[a-z]")
# What OCR may put inside a long token: a space, or a dash/dot glyph that
# never occurs in code.  ("." and "," are not glued: "a.b_c2, d.e3" in code
# would chain far too easily.)
_GAPS = frozenset((" ", "\u2014", "\u2013", "\u00b7"))
_VOWELS = set("aeiouyAEIOUY")
_SEPS = set("+/=_-")
_CONSONANT_RUN_RE = re.compile(r"[^aeiouyAEIOUY]{6,}")

# Letter bigrams covering 99% of bigram mass in English text + code words
# (built offline by tools/build_bigrams.py from 3/4 of the Python stdlib;
# the other 1/4 is held out for the benchmark).  Random strings hit a
# bigram outside this set very quickly.
_COMMON_BIGRAMS = frozenset((
    "ab ac ad af ag ai ak al am an ap ar as at au av aw ax ay ba bc be bi bj bl "
    "bo bp br bs bu by ca cc ce ch ci ck cl cm co cr cs ct cu cy da dd de dg di "
    "dl do dr ds dt du dy ea eb ec ed ee ef eg ei el em en eo ep eq er es et eu "
    "ev ew ex ey fa fe ff fi fl fo fr fs ft fu fy ga ge gg gh gi gl gm gn go gr "
    "gs gt gu ha he hi hl ho hr hs ht hu ia ib ic id ie if ig ik il im in io ip "
    "ir is it iv ix iz je jo ju ka ke ki kl ks kw la lb ld le lf li ll lo lp lr "
    "ls lt lu lv ly ma mb md me mi ml mm mn mo mp ms mt mu na nc nd ne nf ng ni "
    "nk nl nm nn no np ns nt nu nv ny oa ob oc od oe of og oi ok ol om on oo op "
    "or os ot ou ov ow ox pa pd pe ph pi pl po pp pr ps pt pu py qu ra rb rc rd "
    "re rf rg ri rk rl rm rn ro rp rr rs rt ru rv rw ry sa sc se sg sh si sk sl "
    "sm sn so sp ss st su sw sy ta tc td te tf th ti tl tm tn to tp tr ts tt tu "
    "tw ty ua ub uc ud ue uf ug ui ul um un uo up ur us ut va ve vi vo wa we wh "
    "wi wn wo wr ws xa xc xe xi xp xt xy ye yg yi yl yn yo yp ys yt ze zi "
).split())


def shannon_entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


@lru_cache(maxsize=8192)
def _is_wordlike(seg: str) -> bool:
    if len(seg) < 3 or not seg.isalpha():
        return False
    vowels = sum(1 for ch in seg if ch in _VOWELS)
    # at least one vowel per 8 letters ("strengths"), and not vowel soup
    if vowels == 0 or vowels * 8 < len(seg) or vowels / len(seg) > 0.8:
        return False
    if _CONSONANT_RUN_RE.search(seg):
        return False
    low = seg.lower()
    bad = sum(1 for i in range(len(low) - 1) if low[i : i + 2] not in _COMMON_BIGRAMS)
    # Short segments must be fully plausible; long ones may contain the odd
    # rare bigram ("algorithms", "ipv4"…) — random letters rarely form long
    # lowercase runs in the first place.
    return bad <= (len(low) - 1) // 5


def _neutralize_abbrevs(s: str) -> str:
    """Replace short separator-delimited pieces (``_svn_``, ``_ipv4_``,
    ``-sha256``) by separators: abbreviations in snake/kebab-case names
    neither prove nor disprove randomness."""
    if not _SEPS.intersection(s):
        return s
    return _SHORT_ABBREV_RE.sub(
        lambda m: m.group(0) if _is_wordlike(m.group(0)) else "_" * len(m.group(0)), s
    )


def word_fraction(s: str) -> float:
    """Fraction of characters that belong to pronounceable word-like segments.

    Separators and short separator-delimited abbreviations are neutral.
    """
    if not s:
        return 0.0
    s = _neutralize_abbrevs(s)
    segs = _SEG_RE.findall(s)
    covered = sum(len(seg) for seg in segs if _is_wordlike(seg))
    denom = len(s) - sum(1 for ch in s if ch in _SEPS or ch == ".")
    return covered / denom if denom > 0 else 1.0


def bad_bigram_ratio(s: str) -> float:
    """Share of adjacent letter pairs that are not common English bigrams."""
    s = _neutralize_abbrevs(s)
    pairs = [(a + b).lower() for a, b in zip(s, s[1:]) if a.isalpha() and b.isalpha()]
    if len(pairs) < 6:
        return 0.0
    return sum(1 for p in pairs if p not in _COMMON_BIGRAMS) / len(pairs)


def _digit_switches(s: str) -> int:
    """Number of letter<->digit transitions between adjacent characters."""
    return sum(
        1 for a, b in zip(s, s[1:])
        if (a.isdigit() and b.isalpha()) or (a.isalpha() and b.isdigit())
    )


def _char_classes(s: str) -> int:
    classes = 0
    classes += any(ch.isupper() for ch in s)
    classes += any(ch.islower() for ch in s)
    classes += any(ch.isdigit() for ch in s)
    classes += any(ch in _SEPS for ch in s)
    return classes


def _is_repetitive(s: str) -> bool:
    """True for things like 'abababab…' or '0000…' (short repeating unit)."""
    for unit in range(1, 5):
        if len(s) >= unit * 4 and s == (s[:unit] * (len(s) // unit + 1))[: len(s)]:
            return True
    # alphabet / keyboard-order runs: "abcdefghij…", "0123456789ABCDEF"
    steps = sum(1 for a, b in zip(s, s[1:]) if ord(b) - ord(a) == 1)
    return steps * 2 >= len(s)


def _word_limit(s: str) -> float:
    mixed = (
        any(ch.isupper() for ch in s)
        and any(ch.islower() for ch in s)
        and any(ch.isdigit() for ch in s)
    )
    return MAX_WORD_FRACTION_MIXED if mixed else MAX_WORD_FRACTION


def is_high_entropy(piece: str) -> bool:
    """Decide whether a single piece (no further splitting) looks random."""
    s = piece.strip("=")  # base64 padding carries no information
    if len(s) < MIN_LEN:
        return False
    if _is_repetitive(s):
        return False
    h = shannon_entropy(s)
    if _HEX_RE.fullmatch(s):
        return h >= HEX_MIN_ENTROPY
    if s.isalpha() and (s.islower() or s.isupper()):
        return h >= B64_MIN_ENTROPY and bad_bigram_ratio(s) >= SINGLE_CASE_BAD_BIGRAMS
    if _char_classes(s) < 2:
        return False
    if h < B64_MIN_ENTROPY:
        return False
    return (
        word_fraction(s) < _word_limit(s)
        or bad_bigram_ratio(s) >= MIN_BAD_BIGRAM_RATIO
        or _digit_switches(s) >= DIGIT_SWITCH_DENSITY * len(s)
    )


def _is_path_like(run: str) -> bool:
    """``simd/x86_64/jidctint-sse2``: '/'-separated components that are each
    single-case (plus digits/-/_) or made of words.  Random base64 that
    contains '/' has mixed-case random components and fails this."""
    if "/" not in run or "+" in run:
        return False
    for comp in run.strip("=").split("/"):
        letters = "".join(ch for ch in comp if ch.isalpha())
        if not letters or letters.islower() or letters.isupper():
            continue
        if word_fraction(comp) < _word_limit(comp):
            return False
    return True


def run_is_high_entropy(run: str, windows: bool = True) -> bool:
    """Evaluate a candidate run whole, split on separators, and windowed.

    File-path-like runs are not judged whole (their components still are).
    """
    if not _is_path_like(run) and is_high_entropy(run):
        return True
    pieces = [p for p in _SPLIT_RE.split(run) if len(p) >= MIN_LEN]
    for p in pieces:
        if is_high_entropy(p):
            return True
    # A random stretch glued to a word, or a random token with a word-like
    # stretch inside: look at 20-char windows of each separator-free piece.
    # Windows made almost entirely of word-like segments are skipped cheaply
    # (prefix sums), so long camelCase names cost O(n).
    if not windows:
        return False
    for p in pieces:
        if len(p) == MIN_LEN:
            continue
        flags = [0] * len(p)
        for m in _SEG_RE.finditer(p):
            if _is_wordlike(m.group(0)):
                flags[m.start() : m.end()] = [1] * (m.end() - m.start())
        # prefix sums: word-like chars, and positions ending a non-word
        # stretch of >= WINDOW_MIN_STRETCH chars
        covered = [0] * (len(p) + 1)
        stretch_end = [0] * (len(p) + 1)
        gap = 0
        for k, fl in enumerate(flags):
            covered[k + 1] = covered[k] + fl
            gap = 0 if fl else gap + 1
            stretch_end[k + 1] = stretch_end[k] + (gap >= WINDOW_MIN_STRETCH)
        starts = list(range(WINDOW_STRIDE, len(p) - MIN_LEN + 1, WINDOW_STRIDE))
        if starts[-1:] != [len(p) - MIN_LEN]:
            starts.append(len(p) - MIN_LEN)
        for i in starts:
            j = i + MIN_LEN
            if covered[j] - covered[i] > WINDOW_MAX_COVERED:
                continue
            if stretch_end[j] - stretch_end[min(j, i + WINDOW_MIN_STRETCH - 1)] == 0:
                continue  # only short gaps between words ("getElementById")
            if is_high_entropy(p[i:j]):
                return True
    return False


def _alpha_tokenlike(f: str) -> bool:
    if _CASE_MIX_RE.search(f):
        return word_fraction(f) < MAX_WORD_FRACTION_MIXED  # not camelCase words
    if f.istitle() or len(f) < 5:
        return False  # "Hello", names, short words
    return not _is_wordlike(f)


@lru_cache(maxsize=8192)
def _fragment_tokenlike(f: str) -> bool:
    """Could this space-delimited fragment be part of an OCR-split token?

    Plain words (also hyphenated / snake_case ones) never are, so prose is
    never glued; anything carrying digits or random-looking case changes
    is, and the glued string then has to pass the normal checks.
    """
    f = f.strip("=")
    if len(f) < MIN_FRAGMENT:
        return False
    if not any(ch.isalpha() for ch in f):
        # bare digits may be a hex token's tail (all-digit chains are rejected
        # later); dates / versions / IPs ("2026-11-10") are not
        return f.isdigit()
    if any(ch.isdigit() or ch == "+" for ch in f):
        return True
    if f.isalpha():
        return _alpha_tokenlike(f)
    return any(_alpha_tokenlike(p) for p in _SPLIT_RE.split(f) if p)


def _fragment_absorbable(f: str) -> bool:
    """Short non-word fragment next to a detected token (OCR split near an end)."""
    f = f.strip("=")
    if not 2 <= len(f) <= 16:
        return False
    if not any(ch.isalpha() for ch in f):
        return f.isdigit()  # not dates / versions next to a token
    if any(ch.isdigit() or ch in "+/" for ch in f) or _CASE_MIX_RE.search(f):
        return True
    if len(f) < 3 or not f.isalpha() or _is_wordlike(f):
        return False
    return not (f.isupper() and len(f) <= 5)  # acronyms: API, URL


def _glued_spans(text: str, frags: list) -> List[Tuple[int, int]]:
    """Spans of OCR-split tokens: token-like fragments joined by one space."""
    out = []
    chain: list = []

    def flush():
        k = len(chain)
        i = 0
        while i < k - 1:
            hit = None
            # longest sub-chain first (bounded), first hit wins
            for j in range(min(k - 1, i + MAX_CHAIN_FRAGMENTS - 1), i, -1):
                joined = "".join(m.group(0) for m in chain[i : j + 1])
                if len(joined.strip("=")) < MIN_LEN or joined.isdigit():
                    continue
                if len(joined) <= MAX_CHAIN_CHARS and run_is_high_entropy(joined, windows=False):
                    hit = j
                    break
            if hit is None:
                i += 1
            else:
                out.append((chain[i].start(), chain[hit].end()))
                i = hit + 1
        chain.clear()

    prev_end = None
    for m in frags:
        ok = _fragment_tokenlike(m.group(0))
        if ok and chain and text[prev_end : m.start()] in _GAPS:
            chain.append(m)
        else:
            flush()
            if ok:
                chain.append(m)
        prev_end = m.end()
    flush()
    return out


def _absorb_neighbours(text: str, frags: list, spans: List[Tuple[int, int]]):
    """Extend spans over an adjacent short non-word fragment (OCR split near
    one end of a token leaves a few characters on the other side of a gap)."""
    by_end = {m.end(): m for m in frags}
    by_start = {m.start(): m for m in frags}
    out = []
    for s, e in spans:
        left = by_end.get(s - 1)
        if left is not None and text[s - 1] in _GAPS and _fragment_absorbable(left.group(0)):
            s = left.start()
        right = by_start.get(e + 1)
        if right is not None and text[e] in _GAPS and _fragment_absorbable(right.group(0)):
            e = right.end()
        out.append((s, e))
    return out


def _merge(spans: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    spans = sorted(spans)
    merged: List[Tuple[int, int]] = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            if e > merged[-1][1]:
                merged[-1] = (merged[-1][0], e)
        else:
            merged.append((s, e))
    return merged


def find_high_entropy(text: str) -> List[Tuple[int, int]]:
    """Return sorted, non-overlapping (start, end) spans of high-entropy runs."""
    spans = []
    for m in _RUN_RE.finditer(text):
        if run_is_high_entropy(m.group(0)):
            spans.append((m.start(), m.end()))
    if _GAPS.intersection(text):
        frags = list(_FRAG_RE.finditer(text))
        spans = _merge(spans + _glued_spans(text, frags))
        if spans:
            spans = _merge(_absorb_neighbours(text, frags, spans))
    return spans
