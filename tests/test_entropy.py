"""Unit tests for redactor/entropy.py (high-entropy token detector).

Statistical catch-rate / FP numbers live in bench/entropy_stress.py; these
tests pin concrete positives, negatives and the bypasses found in review.
"""
import base64
import os
import random
import string
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from redactor.entropy import (  # noqa: E402
    find_high_entropy,
    is_high_entropy,
    run_is_high_entropy,
    shannon_entropy,
)

B64 = string.ascii_letters + string.digits
ALPHABETS = {
    "base64_std": B64 + "+/",
    "base64_url": B64 + "-_",
    "hex_lower": "0123456789abcdef",
    "hex_upper": "0123456789ABCDEF",
    "base36_lower": string.ascii_lowercase + string.digits,
    "base32_upper": string.ascii_uppercase + "234567",
}


def covered(text, token):
    """Every non-space char of ``token`` (located in ``text``) is inside a span."""
    off = text.index(token)
    spans = find_high_entropy(text)
    return all(
        any(s <= off + i < e for s, e in spans)
        for i, ch in enumerate(token)
        if ch != " "
    )


# ------------------------------------------------------------------ API

def test_shannon_entropy_basics():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    assert shannon_entropy("0123456789abcdef") == pytest.approx(4.0)


def test_spans_sorted_non_overlapping_and_exact():
    a, b = "Xq7Lm2Pz9Kd4Wv8Rt3Ny", "9f8a7b6c5d4e3f2a1b0c9d8e"
    text = f"id={a} and sha {b}."
    spans = find_high_entropy(text)
    assert spans == [(text.index(a), text.index(a) + len(a)), (text.index(b), text.index(b) + len(b))]


def test_run_and_piece_api():
    assert is_high_entropy("Xq7Lm2Pz9Kd4Wv8Rt3Ny")
    assert not is_high_entropy("Xq7Lm2Pz9Kd4Wv8Rt3N")  # 19 chars
    assert run_is_high_entropy("my-service-Xq7Lm2Pz9Kd4Wv8Rt3Ny")
    assert run_is_high_entropy("my-service-Xq7Lm2Pz9Kd4Wv8Rt3Ny", windows=False)
    assert not run_is_high_entropy("getElementsByClassName")


# ------------------------------------------------------------ positives

@pytest.mark.parametrize("token", [
    "Xq7Lm2Pz9Kd4Wv8Rt3Ny",                                   # exactly 20
    "9f8a7b6c5d4e3f2a1b0c",                                   # hex lower, 20
    "9F8A7B6C5D4E3F2A1B0C",                                   # hex upper, 20
    "ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z",
    "sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12",
    "dGhpcyBpcyBhIHNlY3JldCB0b2tlbg==",                       # padded base64
    "xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "a1b2c3d4e5-f6a7b8c9d0-e1f2a3b4c5",                       # hex split by '-'
    "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",                       # base32 TOTP seed
    "fo7alu4opu76o2vrodex",                                   # base36, word-ish
    "FO7ALU4OPU76O2VRODEX",                                   # base36 upper, word-ish
    "qwxzkjvbnmplrtyhgfds",                                   # lowercase letters only
    "QWXZKJVBNMPLRTYHGFDS",                                   # uppercase letters only
    "BearerElliktMiTVXmRfaBPNad",                             # random glued to a word
    "mySecretXq7Lm2Pz9Kd4Wv8Rt3Ny",
])
def test_tokens_flagged(token):
    for ctx in (" {} ", "key: {}", '"{}"', "({})", "'{}',", "token={};", "see {}."):
        text = ctx.format(token)
        assert covered(text, token), (ctx, token, find_high_entropy(text))


def test_jwt_all_parts():
    jwt = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
           "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
    text = f"Authorization: Bearer {jwt}"
    for part in jwt.split("."):
        assert covered(text, part)


def test_base32_long_padding_fully_covered():
    tok = base64.b32encode(b"\x8a" + bytes(range(20, 41))).decode()
    assert tok.endswith("====")
    assert covered(f"secret: {tok}", tok)


@pytest.mark.parametrize("text, token", [
    ("Xq7Lm2Pz9Kd4 Wv8Rt3Ny6Bh1", "Xq7Lm2Pz9Kd4 Wv8Rt3Ny6Bh1"),           # OCR space
    ("sha a3f9c2e1b7d4 0f6e8a2c9b1d ok", "a3f9c2e1b7d4 0f6e8a2c9b1d"),     # hex + space
    ("key Xq7Lm2Pz9K\u2014d4Wv8Rt3Ny.", "Xq7Lm2Pz9K\u2014d4Wv8Rt3Ny"),     # em dash
    ("Grzm vtBXIhpqsggBMfJeXr8K", "Grzm vtBXIhpqsggBMfJeXr8K"),           # short head
    ("see H+ug EiyXenhkqVOYfn/XJougs8BgR4CAZj/oo.", "H+ug EiyXenhkqVOYfn/XJougs8BgR4CAZj/oo"),
    ("token 4G+Zs1b1Th/s9IavpJbxdxTewO6hw4p DR+q", "4G+Zs1b1Th/s9IavpJbxdxTewO6hw4p DR+q"),
])
def test_ocr_split_tokens(text, token):
    assert covered(text, token), find_high_entropy(text)


@pytest.mark.parametrize("name, alpha", sorted(ALPHABETS.items()))
def test_catch_rate_seeded(name, alpha):
    r = random.Random(1234)
    n = 400
    hits = sum(
        bool(find_high_entropy(" " + "".join(r.choice(alpha) for _ in range(L)) + " "))
        for L in [20] * n
    )
    assert hits / n >= 0.985, (name, hits)


def test_ocr_space_catch_rate_seeded():
    r = random.Random(99)
    n, hits = 300, 0
    for _ in range(n):
        t = "".join(r.choice(ALPHABETS["base64_std"]) for _ in range(r.randint(20, 40)))
        i = r.randint(4, len(t) - 4)
        t = t[:i] + " " + t[i:]
        hits += covered(f"key: {t}", t)
    assert hits / n >= 0.97


# ------------------------------------------------------------ negatives

LONG_WORDS = [
    "internationalization", "counterrevolutionaries", "uncharacteristically",
    "incomprehensibilities", "electroencephalography", "deinstitutionalization",
    "INTERNATIONALIZATION", "Antidisestablishmentarianism", "compartmentalization",
    "telecommunications", "thequickbrownfoxjumpsoverthelazydog",
    "MySuperSecretPassword2024ForProduction", "depth-first-algorithm",
    "state-of-the-art-implementation", "well-known-configuration-directory",
]

IDENTIFIERS = [
    "getElementsByClassName", "AbstractSingletonProxyFactoryBean",
    "XMLHttpRequestEventTarget", "test_ipv4_mapped_ipv6_to_str",
    "_ipv4_mapped_ipv6_to_str", "_svn_info_xml_rev_re", "_OP_NO_SSLv2_OR_SSLv3",
    "_BRACELESS_IPV6_ADDRZ_RE", "disable_nagle_algorithm", "_looks_like_bpo_44860",
    "DEFAULT_BUFFER_SIZE_LIMIT", "sha256WithRSAEncryption", "x86_64-linux-gnu-gcc-14",
    "PYTHONDONTWRITEBYTECODE", "assertCountEqual_with_unicode", "base64_urlsafe_decode",
]

PATHS = [
    "/usr/local/lib/python3.14/site-packages/pip/_internal/cli/main.py",
    "simd/x86_64/jidctint-sse2.asm", "sysdeps/ieee754/ldbl-128ibm/e_fmodl.c",
    "libavfilter/vf_hqdn3d.c", "wcsmbs/tst-fgetwc-after-eof.c",
    "C:/Users/someone/AppData/Local/Programs/Python/Python314/python.exe",
]

LINES = [
    "The quick brown fox jumps over the lazy dog while internationalization proceeds.",
    "Copyright 2001 2002 2003 2004 2005 2006 Free Software Foundation, Inc.",
    "2014-2018 Jan-Michael Brummer",
    "For IPv4-mapped IPv6-addresses the is_private value is determined by the",
    "version 3.2.1 released 2024-01-15 with fixes",
    "dblSlashComment defaultName dictOf disableMemoization downcaseTokens enableLeftRecursion",
    "setFailAction setName setParseAction setResultsName setWhitespaceChars sglQuotedString",
    "SSLContext sets OP_NO_SSLv2, OP_NO_SSLv3, OP_NO_COMPRESSION,",
    "failures2, tries2, skips2 = self._stats.get(test.name, (0, 0, 0))",
    "stdin_rfd = msvcrt.open_osfhandle(stdin_rh, os.O_RDONLY)",
    'print(f"{user_id}: {request_count} requests in {elapsed_ms:.2f} ms")',
    "def test_something_quite_long_but_ordinary(self, tmp_path, monkeypatch):",
    "const handleSubmitButtonClick = useCallback(async (event) => {",
    "2024-01-15T10:23:45.123Z INFO request_id=abc123 user=bob path=/api/v1/users",
    "[2024-01-15 10:23:45,123] WARNING urllib3.connectionpool: Retrying (Retry(total=4))",
    "A1 B2 C3 D4 E5 F6 G7 H8 I9 J0",
    "abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ 0123456789abcdefABCDEF",
    "aaaaaaaaaaaaaaaaaaaaaaaa ---------------------------- ========================",
    "Xq7Lm2Pz9Kd4Wv8Rt3N is 19 chars, as is the git hash 1a2b3c4d5e6f7a8",
    "state-of-the-art, well-known, up-to-date, run-of-the-mill hyphenated words",
]


@pytest.mark.parametrize("text", LONG_WORDS + IDENTIFIERS + PATHS + LINES)
def test_not_flagged(text):
    assert find_high_entropy(text) == [], find_high_entropy(text)


def test_prose_words_never_glued():
    words = ("ordinary prose with many words like configuration "
             "documentation implementation responsibilities").split()
    r = random.Random(5)
    for _ in range(200):
        r.shuffle(words)
        line = " ".join(words)
        assert find_high_entropy(line) == []


# ------------------------------------------------------------------ speed

def test_full_screen_fast():
    r = random.Random(7)
    lines = []
    for i in range(60):
        kind = i % 5
        if kind == 0:
            lines.append(" ".join(f"v{j}ab" for j in range(40)))
        elif kind == 1:
            lines.append("getElementById" * 12)
        elif kind == 2:
            lines.append(" ".join("".join(r.choice(B64) for _ in range(40)) for _ in range(4)))
        else:
            lines.append(LINES[i % len(LINES)] * 2)
    best = float("inf")
    for _ in range(3):
        t0 = time.perf_counter()
        for ln in lines:
            find_high_entropy(ln)
        best = min(best, time.perf_counter() - t0)
    assert best < 0.05, f"{best * 1000:.1f} ms per screen"


def test_ocr_glue_does_not_swallow_dates_or_words():
    tok = "ozUQBMa9ydYtGKbeUPgxhFLPE6PH"
    text = f"sk- PF {tok} 2026-11-10 10:23:45 Bearer next"
    spans = find_high_entropy(text)
    assert covered(text, tok)
    assert all(e <= text.index(" 2026") for s, e in spans), spans
