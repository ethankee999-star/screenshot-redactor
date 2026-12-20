"""Rule engine: find secrets in OCR'd text lines.

Pure Python, regex based, no dependencies.  Works on a list of text lines
(the OCR output, one entry per visual line) and returns character spans.

Bias: over-redacting is fine, under-redacting is the failure.  Patterns are
loose on purpose and tolerate common OCR noise (unicode dashes, a stray
space around '@', truncated tokens).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Tuple

from . import entropy

# ---------------------------------------------------------------------------
# categories (used for the human summary) and their display labels
# ---------------------------------------------------------------------------
CATEGORY_LABELS = {
    "private_key": ("private key", "private keys"),
    "api_key": ("API key", "API keys"),
    "url_credentials": ("URL credential", "URL credentials"),
    "card": ("card number", "card numbers"),
    "email": ("email", "emails"),
    "phone": ("phone number", "phone numbers"),
    "internal_host": ("internal host", "internal hosts"),
    "high_entropy": ("high-entropy token", "high-entropy tokens"),
    "assignment": ("secret assignment", "secret assignments"),
}
# When hits overlap, the earlier category names the merged item.
CATEGORY_PRIORITY = list(CATEGORY_LABELS)


@dataclass
class Hit:
    rule: str  # fine-grained rule id, e.g. "openai_key"
    category: str  # key of CATEGORY_LABELS
    line: int  # index into the lines list
    start: int  # char offset within the line (inclusive)
    end: int  # char offset within the line (exclusive)
    text: str = field(repr=False, default="")

    def masked(self) -> str:
        t = self.text
        if len(t) <= 6:
            return "*" * len(t)
        return "%s…(%d chars)" % (t[:3], len(t))


# ---------------------------------------------------------------------------
# normalisation (1:1 character mapping so offsets stay valid)
# ---------------------------------------------------------------------------
_CHAR_MAP = {
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-",
    "\u2015": "-", "\u2212": "-", "\u2018": "'", "\u2019": "'", "\u201c": '"',
    "\u201d": '"', "\u00a0": " ", "\u2007": " ", "\u202f": " ", "\uff1a": ":",
    "\uff1d": "=", "\uff20": "@",
}
_TRANS = str.maketrans(_CHAR_MAP)


def normalize(line: str) -> str:
    return line.translate(_TRANS)


# ---------------------------------------------------------------------------
# token shapes
# ---------------------------------------------------------------------------
_TOKEN_RULES: List[Tuple[str, re.Pattern]] = [
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_\-*•]{4,}")),
    ("openai_key", re.compile(r"(?<![A-Za-z0-9])sk-(?!ant-)[A-Za-z0-9_\-*•]{4,}")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("aws_access_key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{12,}")),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_\-]{16,}")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{6,}(?:\.[A-Za-z0-9_\-]*){0,2}")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])xox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("stripe_key", re.compile(r"(?<![A-Za-z0-9])[rsp]k_(?:live|test)_[A-Za-z0-9]{10,}")),
    ("gitlab_token", re.compile(r"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_\-]{12,}")),
    ("bearer_token", re.compile(r"(?i)(?<![A-Za-z0-9])bearer\s+[A-Za-z0-9_\-.=+/~]{8,}")),
]

_MASK_RUN = re.compile(r"[*•]{3,}")
# "the password for X is hunter2", "token was abc123"
_PROSE_SECRET = re.compile(
    r"(?i)\b(?:pass(?:word|code|phrase)?|pwd|pin|token|secret|api\s?key|credentials?)\b"
    r"[^.:=\n]{0,40}?\b(?:is|was|=|:)\s+[\"'`]?(?P<value>[^\s\"'`]{4,})"
)
# password-shaped word: lower+upper+digit+symbol, 8+ chars
_PASSWORD_LIKE = re.compile(r"(?<!\S)[^\s]{8,64}(?!\S)")
_URLISH = re.compile(r"(?i)^(?:[a-z][a-z0-9+.\-]*://|www\.|/)")

# ---------------------------------------------------------------------------
# private keys (multi-line)
# ---------------------------------------------------------------------------
_PK_BEGIN = re.compile(r"-*\s*BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY(?:\s+BLOCK)?\s*-*", re.I)
_PK_END = re.compile(r"-*\s*END\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY(?:\s+BLOCK)?\s*-*", re.I)

# ---------------------------------------------------------------------------
# assignment lines
# ---------------------------------------------------------------------------
_SENSITIVE_KW = (
    r"pass(?:word|wd|phrase)?|pwd|secret|token|api[_\-\s]?key|apikey|"
    r"access[_\-]?key|private[_\-]?key|auth(?:orization)?|credentials?|"
    r"session(?:[_\-]?id)?|cookie|client[_\-]?secret|dsn|signature|salt|"
    r"conn(?:ection)?[_\-]?str(?:ing)?|webhook"
)
# keyword anywhere in a name, keyword may be followed by another name part;
# case-insensitive keyword but the boundary after it uses case (camelCase)
_ASSIGN_SENSITIVE = re.compile(
    r"(?<![\w])"
    r"(?P<name>[\w.\-]*?(?i:" + _SENSITIVE_KW + r")(?:[_.\-][\w.\-]*|[A-Z0-9][\w.\-]*)?)"
    r"[\"']?\s*(?:=>|:=|:|=)\s*(?P<value>\S.*)"
)
# NAME=value with no spaces, any identifier (also --flag=value, ?a=b)
_ASSIGN_COMPACT = re.compile(r"(?<![\w.])(?P<name>[A-Za-z_][A-Za-z0-9_.\-]*)=(?![=\s])(?P<value>\S+)")
# ENV_STYLE: value / ENV_STYLE = value  (upper-case names)
_ASSIGN_ENV = re.compile(r"(?<![\w.])(?P<name>[A-Z][A-Z0-9_]*[A-Z0-9])\s*(?::|=)\s*(?P<value>\S.*)")
# key: value where the key looks like a config key (snake/kebab/dotted, or a
# lowercase key at the start of a YAML/JSON-ish line, or a quoted key)
_ASSIGN_COLON = re.compile(
    r"(?:^\s*(?P<k1>[a-z][a-z0-9]*(?:[_.\-][A-Za-z0-9]+)*)"
    r"|(?<![\w.])(?P<k2>[A-Za-z][A-Za-z0-9]*(?:[_.\-][A-Za-z0-9]+)+)"
    r"|[\"'](?P<k3>[A-Za-z_][\w.\-]*)[\"'])"
    r"\s*:\s+(?P<value>\S.*)"
)
_COLON_STOPLIST = {
    "error", "warning", "warn", "info", "debug", "note", "hint", "trace", "fatal", "usage", "example",
    "caused", "at", "see", "tip", "local", "network", "http", "https", "file", "line", "test", "tests",
}
# name = value (spaced) with a literal-looking value (not code expressions)
_ASSIGN_SPACED = re.compile(
    r"(?<![\w.])(?P<name>[A-Za-z_][\w.\-]*)\s+=\s+"
    r"(?P<value>\"[^\"]*\"?|'[^']*'?|[^\s()\[\]{},;]+)(?=[\s,;)]|$)"
)
# upper-case words that are almost always log prefixes, not variables
_ENV_STOPLIST = {
    "ERROR", "ERR", "WARN", "WARNING", "INFO", "DEBUG", "NOTE", "TODO", "FIXME",
    "FATAL", "TRACE", "HINT", "FAIL", "FAILED", "PASSED", "OK", "GET", "POST",
    "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "HTTP", "HTTPS", "UTC", "AM", "PM",
    "TIP", "USAGE", "EXAMPLE", "STEP", "SUCCESS", "DONE",
}

# ---------------------------------------------------------------------------
# PII
# ---------------------------------------------------------------------------
_EMAIL = re.compile(
    r"[A-Za-z0-9_%+\-]+(?:\.\s?[A-Za-z0-9_%+\-]+)*\s?@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}"
)
# fallback when OCR dropped/spaced the dot before the TLD: "jane@example jp"
_EMAIL_LOOSE = re.compile(
    r"[A-Za-z0-9_%+\-]+(?:\.\s?[A-Za-z0-9_%+\-]+)*\s?@[A-Za-z0-9][A-Za-z0-9\-]*"
    r"(?:[.,]\s?[A-Za-z0-9\-]+)*(?:[.,]\s|\s|,)[a-z]{2,3}(?![\w])"
)
_URL_CREDS = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s:/@]+:[^\s@/]+@\S+")

# phone: generous candidate, then validated in code
_PHONE_CAND = re.compile(
    r"(?<![\w+/.\-])"
    r"(?:\+\s?|00)?"
    r"(?:\(\s?\d{1,5}\s?\)|\d{7,15}(?!\d)|\d{1,6})"
    r"(?:(?:[ .\-]|\s?\(\s?|\s?\)\s?)\(?\d{1,8}\)?){0,7}"
    r"(?![\w])"
)
_DATE_RE = re.compile(r"^(?:\d{4}[-./]\d{1,2}[-./]\d{1,2}|\d{1,2}[-./]\d{1,2}[-./]\d{2,4})$")
_DATETIME_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_VERSION_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){1,4}$")
_CARD_CAND = re.compile(r"(?<![\d])(?:\d[ \-]?){12,18}\d(?![\d])")

# ---------------------------------------------------------------------------
# internal hosts
# ---------------------------------------------------------------------------
_PORT = r"(?::\d{1,5})?"
_HOST_RULES: List[Tuple[str, re.Pattern]] = [
    ("localhost", re.compile(r"(?i)(?<![\w\-])localhost" + _PORT + r"(?![\w\-])")),
    ("loopback_ip", re.compile(r"(?<![\d.])127\.\d{1,3}\.\d{1,3}\.\d{1,3}" + _PORT)),
    ("private_ip_10", re.compile(r"(?<![\d.])10\.\d{1,3}\.\d{1,3}\.\d{1,3}" + _PORT)),
    ("private_ip_192", re.compile(r"(?<![\d.])192\.168\.\d{1,3}\.\d{1,3}" + _PORT)),
    ("private_ip_172", re.compile(r"(?<![\d.])172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}" + _PORT)),
    ("unspecified_ip", re.compile(r"(?<![\d.])0\.0\.0\.0" + _PORT)),
    ("internal_domain", re.compile(
        r"(?i)(?<![\w\-.])(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+"
        r"(?:internal|local|localdomain|lan|corp|intranet|home\.arpa)" + _PORT + r"(?![\w\-])"
    )),
    # OCR sometimes drops the dot: "db-primaryinternal:5432"
    ("internal_domain", re.compile(
        r"(?i)(?<![\w\-.:/])[a-z0-9][a-z0-9\-.]*(?:internal|local|corp|lan):\d{2,5}(?!\d)"
    )),
]


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _valid_phone(s: str) -> bool:
    s = s.strip()
    digits = re.sub(r"\D", "", s)
    n = len(digits)
    intl = s.startswith("+") or (s.startswith("00") and n >= 10)
    if n < 7 or n > 15:
        return False
    if re.search(r"[ .\-]{2,}", s):
        return False
    groups = [g for g in re.split(r"[ .\-()]+", s.lstrip("+")) if g]
    if len(groups) > (7 if intl else 6):
        return False
    if intl:
        return n >= 8
    if _DATE_RE.match(s) or _IP_RE.match(s) or _VERSION_RE.match(s):
        return False
    if "(" in s:
        return n >= 7
    if len(groups) == 1:
        # bare digit run: 10–15 digits looks like a phone (07911123456, 4155552671)
        return 10 <= n <= 15
    if n == 7:
        return bool(re.fullmatch(r"\d{3}[ .\-]\d{4}", s))
    # dotted numbers with tiny groups are usually versions/decimals
    if "." in s and all(len(g) <= 2 for g in groups):
        return False
    return n >= 8


def _iter_phone(line: str) -> Iterable[Tuple[int, int]]:
    for m in _PHONE_CAND.finditer(line):
        s, e = m.start(), m.end()
        text = m.group(0)
        # trim trailing separators/parens that the candidate swallowed
        while text and text[-1] in " .-(":
            text = text[:-1]
            e -= 1
        if _valid_phone(text):
            yield s, e


def _iter_cards(line: str) -> Iterable[Tuple[int, int]]:
    for m in _CARD_CAND.finditer(line):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits) and len(set(digits)) > 1:
            yield m.start(), m.end()


def _rstrip_span(line: str, s: int, e: int) -> Tuple[int, int]:
    while e > s and line[e - 1].isspace():
        e -= 1
    return s, e


def scan_line(line: str, idx: int = 0) -> List[Hit]:
    """Scan a single (already split) line.  Private-key blocks need
    :func:`scan_lines` because they span several lines."""
    raw = line
    line = normalize(line)
    hits: List[Hit] = []

    def add(rule, cat, s, e):
        if e > s:
            hits.append(Hit(rule, cat, idx, s, e, raw[s:e]))

    for rule, rx in _TOKEN_RULES:
        for m in rx.finditer(line):
            e = m.end()
            if _MASK_RUN.search(line, m.start()) and _MASK_RUN.search(line, m.start()).start() <= m.end() + 2:
                e = len(line.rstrip())  # partially masked key: tail may still leak
            add(rule, "api_key", m.start(), e)

    for m in _PROSE_SECRET.finditer(line):
        add("prose_secret", "assignment", m.start("value"), m.end("value"))
    for m in _PASSWORD_LIKE.finditer(line):
        w = m.group(0)
        if sum((any(c.islower() for c in w), any(c.isupper() for c in w), any(c.isdigit() for c in w),
                any(not c.isalnum() for c in w))) >= 4 and not _URLISH.match(w) and "=" not in w:
            add("password_like", "assignment", m.start(), m.end())

    for m in _URL_CREDS.finditer(line):
        add("url_credentials", "url_credentials", m.start(), m.end())

    strict = []
    for m in _EMAIL.finditer(line):
        strict.append((m.start(), m.end()))
        add("email", "email", m.start(), m.end())
    for m in _EMAIL_LOOSE.finditer(line):
        at = line.index("@", m.start())
        if not any(s_ <= at < e_ for s_, e_ in strict):
            add("email", "email", m.start(), m.end())

    for s, e in _iter_cards(line):
        add("card_luhn", "card", s, e)

    for s, e in _iter_phone(line):
        add("phone", "phone", s, e)

    for rule, rx in _HOST_RULES:
        for m in rx.finditer(line):
            add(rule, "internal_host", m.start(), m.end())

    for s, e in entropy.find_high_entropy(line):
        add("high_entropy", "high_entropy", s, e)

    # assignments: redact the value, keep the name for context
    for m in _ASSIGN_SENSITIVE.finditer(line):
        s, e = _rstrip_span(line, m.start("value"), m.end("value"))
        add("sensitive_assignment", "assignment", s, e)
    for m in _ASSIGN_COMPACT.finditer(line):
        add("assignment", "assignment", m.start("value"), m.end("value"))
    for m in _ASSIGN_COLON.finditer(line):
        key = (m.group("k1") or m.group("k2") or m.group("k3") or "").lower()
        if key in _COLON_STOPLIST or key.endswith(("error", "exception", "warning")):
            continue
        s_, e_ = _rstrip_span(line, m.start("value"), m.end("value"))
        add("colon_assignment", "assignment", s_, e_)
    for m in _ASSIGN_SPACED.finditer(line):
        add("spaced_assignment", "assignment", m.start("value"), m.end("value"))
    for m in _ASSIGN_ENV.finditer(line):
        if m.group("name") in _ENV_STOPLIST:
            continue
        s, e = _rstrip_span(line, m.start("value"), m.end("value"))
        add("env_assignment", "assignment", s, e)

    if _PK_BEGIN.search(line) or _PK_END.search(line):
        add("private_key", "private_key", 0, len(line.rstrip()))

    return hits


def scan_lines(lines: List[str]) -> List[Hit]:
    """Scan OCR lines (in reading order).  Handles multi-line private keys:
    everything from a BEGIN … PRIVATE KEY line through the matching END line
    is redacted; with no END line, everything after BEGIN is redacted (fail
    closed)."""
    hits: List[Hit] = []
    in_key = False
    for i, line in enumerate(lines):
        norm = normalize(line)
        if not in_key and _PK_BEGIN.search(norm):
            in_key = True
        if in_key:
            if norm.strip():
                hits.append(Hit("private_key", "private_key", i, 0, len(norm.rstrip()), line))
            if _PK_END.search(norm):
                in_key = False
            continue
        hits.extend(scan_line(line, i))
    return hits


def scan_text(text: str) -> List[Hit]:
    return scan_lines(text.splitlines())


# ---------------------------------------------------------------------------
# summarising
# ---------------------------------------------------------------------------
def merge_hits(hits: List[Hit]) -> List[Hit]:
    """Merge overlapping hits on the same line into single 'items', each
    labelled with the highest-priority category involved.  Private-key
    lines belonging to one block count as one item."""
    out: List[Hit] = []
    by_line = {}
    for h in hits:
        by_line.setdefault(h.line, []).append(h)
    for line_no in sorted(by_line):
        group = sorted(by_line[line_no], key=lambda h: (h.start, -h.end))
        cur: Optional[Hit] = None
        for h in group:
            if cur is not None and h.start < cur.end:
                if CATEGORY_PRIORITY.index(h.category) < CATEGORY_PRIORITY.index(cur.category):
                    cur.category, cur.rule = h.category, h.rule
                if h.end > cur.end:
                    cur.end = h.end
                continue
            cur = Hit(h.rule, h.category, h.line, h.start, h.end, h.text)
            out.append(cur)
    # collapse consecutive private-key lines into one item
    merged: List[Hit] = []
    for h in out:
        if (
            h.category == "private_key"
            and merged
            and merged[-1].category == "private_key"
            and merged[-1].line in (h.line, h.line - 1)
        ):
            merged[-1].line = h.line
            continue
        merged.append(h)
    return merged


def summarize(hits: List[Hit]) -> dict:
    items = merge_hits(hits)
    counts: dict = {}
    for h in items:
        counts[h.category] = counts.get(h.category, 0) + 1
    rules: dict = {}
    for h in hits:
        rules[h.rule] = rules.get(h.rule, 0) + 1
    return {"total": len(items), "by_category": counts, "by_rule": rules}


def human_summary(by_category: dict) -> str:
    total = sum(by_category.values())
    if total == 0:
        return "clean — nothing sensitive found"
    parts = []
    for cat in CATEGORY_PRIORITY:
        n = by_category.get(cat, 0)
        if n:
            sing, plur = CATEGORY_LABELS[cat]
            parts.append("%d %s" % (n, sing if n == 1 else plur))
    return "Redacted %d item%s — %s" % (total, "" if total == 1 else "s", ", ".join(parts))
