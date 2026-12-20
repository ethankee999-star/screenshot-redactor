"""Unit tests for the rule engine — one group per rule in the spec."""
import pytest

from redactor import rules


def cats(text):
    return {h.category for h in rules.scan_text(text)}


def rules_hit(text):
    return {h.rule for h in rules.scan_text(text)}


def covered(text, secret):
    """True if some hit span fully covers ``secret`` in ``text``."""
    lines = text.splitlines()
    for h in rules.scan_text(text):
        line = lines[h.line]
        i = line.find(secret)
        while i >= 0:
            if h.start <= i and h.end >= i + len(secret):
                return True
            i = line.find(secret, i + 1)
    return False


# --------------------------------------------------------------------------- token shapes
@pytest.mark.parametrize("tok,rule", [
    ("sk-proj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z", "openai_key"),
    ("sk-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb3dEf6h", "openai_key"),
    ("sk-ant-api03-Zx9_Yw8-Vu7tS6rQ5pO4nM3lK2jI1hG0fE", "anthropic_key"),
    ("ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "github_token"),
    ("github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuv", "github_token"),
    ("AKIAIOSFODNN7EXAMPLE", "aws_access_key"),
    ("AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY", "google_api_key"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "jwt"),
    ("xoxb-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx", "slack_token"),
    ("sk_live_51HxAbCdEfGhIjKlMnOpQrSt", "stripe_key"),
    ("glpat-AbCdEfGhIjKlMnOpQrSt", "gitlab_token"),
])
def test_token_shapes(tok, rule):
    text = "found token %s in log" % tok
    assert rule in rules_hit(text)
    assert "api_key" in cats(text)
    assert covered(text, tok)


def test_masked_key_redacts_to_end_of_line():
    t = "Incorrect API key provided: sk-proj-MfIQ*****************bcqF. You can find"
    hits = [h for h in rules.scan_text(t) if h.rule == "openai_key"]
    assert hits and t[hits[0].start:hits[0].end].endswith("You can find")


def test_bearer_header():
    t = 'curl -H "Authorization: Bearer abc123def456ghi789"'
    assert covered(t, "abc123def456ghi789")


# --------------------------------------------------------------------------- high entropy (detail in test_entropy.py)
def test_high_entropy_rule_in_engine():
    t = "nonce 3q2+7w8eKd/Zo1mN4pQ7rS0tUvW9xYz1"
    assert "high_entropy" in cats(t)


# --------------------------------------------------------------------------- assignments
@pytest.mark.parametrize("line,secret", [
    ("PASSWORD=hunter2", "hunter2"),
    ("API_KEY=abc", "abc"),
    ("SECRET=x9", "x9"),
    ("DB_PASS: tops3cret", "tops3cret"),
    ("export GITHUB_TOKEN=whatever", "whatever"),
    ("NODE_ENV=production", "production"),            # any NAME=value
    ("--auth-token=qwerty123", "qwerty123"),
    ("password: correct horse battery staple", "correct horse battery staple"),
    ("  client_secret: abcd1234", "abcd1234"),
    ("  user: app", "app"),                            # yaml key: value
    ('  "refresh_token": "r1"', '"r1"'),
    ("region = us-east-1", "us-east-1"),
    ("SECRET_KEY = 'django-insecure-x'", "'django-insecure-x'"),
    ("dbPassword = 'pw'", "'pw'"),
    ("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ("The password for the shared account is Wint3r!s-C0ming until Friday.", "Wint3r!s-C0ming"),
])
def test_assignments(line, secret):
    assert "assignment" in cats(line) or covered(line, secret)
    assert covered(line, secret), line


def test_assignment_keeps_name_visible():
    hits = [h for h in rules.scan_text("PASSWORD=hunter2") if h.category == "assignment"]
    assert all(h.start >= len("PASSWORD=") for h in hits)


@pytest.mark.parametrize("line", [
    "ERROR: connection refused",
    "Error: Request failed with status code 403",
    "TypeError: cannot read properties of undefined",
    "    if window_size <= 0:",
    "    result = []",
    "a == b",
])
def test_assignment_non_matches(line):
    assert "assignment" not in cats(line)


# --------------------------------------------------------------------------- PII: email
@pytest.mark.parametrize("t,e", [
    ("contact jane.doe+tag@example.co.uk now", "jane.doe+tag@example.co.uk"),
    ("From: Priya <priya.nair@globex-corp.com>", "priya.nair@globex-corp.com"),
    ("aiko.tanaka@example jp", "aiko.tanaka@example jp"),        # OCR dropped the dot
    ("rahul. mehta@example.in", "rahul. mehta@example.in"),      # OCR spaced the dot
])
def test_email(t, e):
    assert "email" in cats(t)
    assert covered(t, e)


def test_email_negatives():
    assert "email" not in cats("dev@mbp ~/src/app % npm test")
    assert "email" not in cats("npm i @types/node")


# --------------------------------------------------------------------------- PII: phones (international)
@pytest.mark.parametrize("num", [
    "+65 9123 4567", "+44 20 7946 0958", "+1 (212) 555-0147", "+49 30 901820",
    "+81 90-1234-5678", "+91 98765 43210", "+33 1 42 68 53 00", "+61 2 9374 4000",
    "+55 11 91234-5678", "+27 21 555 0123", "+971 4 555 0199", "+52 55 5555 0123",
    "+86 138 0013 8000", "+353 1 555 0142", "+7 495 123-45-67", "+82 2-312-3456",
    "+234 803 123 4567", "+64 21 123 4567",
    "020 7946 0958", "(02) 9374 4000", "0049 89 1234567", "(415) 555-2671",
    "415-555-2671", "415.555.2671", "07911 123456", "4155552671",
])
def test_phone_international(num):
    t = "call %s today" % num
    assert "phone" in cats(t), num
    assert covered(t, num), num


@pytest.mark.parametrize("t", [
    "version 1.2.3 released", "on 2026-12-20 at noon", "took 412ms", "pid 4242",
    "port 8080", "line 42, col 7", "status code 403",
])
def test_phone_negatives(t):
    assert "phone" not in cats(t)


# --------------------------------------------------------------------------- PII: cards
@pytest.mark.parametrize("pan", ["4111 1111 1111 1111", "5500-0000-0000-0004", "3782 822463 10005", "4012888888881881"])
def test_card_luhn(pan):
    t = "card %s exp 12/29" % pan
    assert "card" in cats(t)
    assert covered(t, pan)


def test_card_requires_luhn():
    assert not rules.luhn_ok("4111111111111112")
    assert "card" not in cats("order 4111 1111 1111 1112")


# --------------------------------------------------------------------------- private keys
def test_private_key_block():
    text = "\n".join([
        "$ cat id_rsa",
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEpAIBAAKCAQEA3Tz2mr7SZiAMfQyuvBjM9Oi",
        "Z1BjP5CE/Wm/Rr500P",
        "-----END RSA PRIVATE KEY-----",
        "$ echo done",
    ])
    lines = {h.line for h in rules.scan_text(text) if h.category == "private_key"}
    assert lines == {1, 2, 3, 4}


def test_private_key_without_end_fails_closed():
    text = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nmore\n"
    lines = {h.line for h in rules.scan_text(text) if h.category == "private_key"}
    assert lines == {0, 1, 2}


def test_private_key_ocr_noise():
    assert "private_key" in cats("—— BEGIN EC PRIVATE KEY ——")


# --------------------------------------------------------------------------- internal hosts
@pytest.mark.parametrize("h", [
    "localhost:3000", "localhost", "127.0.0.1:8080", "10.0.3.12", "10.255.0.1:22",
    "192.168.1.24:3000", "172.16.0.5", "db.internal", "payments.internal:8443",
    "printer.local", "staging-01.corp", "db-primaryinternal:5432",
])
def test_internal_hosts(h):
    t = "connect to %s now" % h
    assert "internal_host" in cats(t), h
    assert covered(t, h)


@pytest.mark.parametrize("t", ["see example.com", "8.8.8.8", "172.32.0.1", "Internal Server Error",
                               "node:internal/process/task_queues:95:5"])
def test_internal_host_negatives(t):
    assert "internal_host" not in cats(t)


# --------------------------------------------------------------------------- misc
def test_url_credentials():
    t = "DATABASE_URL=postgres://app:s3cr3t@db.example.com:5432/app"
    assert "url_credentials" in cats(t)


def test_prose_is_clean():
    t = ("The quick brown fox jumps over the lazy dog. Build finished in 4.2 seconds "
         "and all 20 tests passed; see the documentation for details.")
    assert rules.scan_text(t) == []


def test_human_summary():
    s = rules.human_summary({"api_key": 1, "email": 1, "internal_host": 1})
    assert s == "Redacted 3 items — 1 API key, 1 email, 1 internal host"
    assert rules.human_summary({}).startswith("clean")


def test_unicode_dash_normalisation():
    assert "api_key" in cats("key sk\u2010ant\u2010api03\u2010abcdefghijklmnop")
