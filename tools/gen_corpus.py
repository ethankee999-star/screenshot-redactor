#!/usr/bin/env python3
"""Generate the synthetic screenshot corpus (deterministic, seeded).

Writes corpus/images/*.png and corpus/manifest.json.  Every planted secret
is recorded with its category, its exact text, a "core" (the random part
used for leak checks after re-OCR) and its pixel bounding box, so the test
suite can verify (a) the box is fully covered by opaque fill and (b) the
secret cannot be read back from the redacted image.

All keys/tokens/people/numbers are fake.  Phone numbers use reserved/fictional
ranges where they exist; card numbers are the public test PANs.

Usage:  python3 tools/gen_corpus.py [--out corpus]
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import random
import string

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FONTS = os.path.join(ROOT, "corpus", "fonts")
MONO = os.path.join(FONTS, "DejaVuSansMono.ttf")
SANS = os.path.join(FONTS, "DejaVuSans.ttf")
BOLD = os.path.join(FONTS, "DejaVuSans-Bold.ttf")

rng = random.Random(20261220)
B62 = string.ascii_letters + string.digits


def r(alpha, n):
    return "".join(rng.choice(alpha) for _ in range(n))


def b62(n):
    return r(B62, n)


def b64(n):
    return r(B62 + "+/", n)


def b64url(n):
    return r(B62 + "-_", n)


def hexs(n, upper=False):
    return r("0123456789ABCDEF" if upper else "0123456789abcdef", n)


def jwt():
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(
        ('{"sub":"%d","name":"Test User","iat":%d}' % (rng.randint(10**6, 10**7), rng.randint(1700000000, 1800000000))).encode()
    ).rstrip(b"=").decode()
    return "%s.%s.%s" % (hdr, body, b64url(43))


def font(path, size):
    return ImageFont.truetype(path, size)


class S:
    """A secret text segment."""

    def __init__(self, text, cat, core=None):
        self.text, self.cat, self.core = text, cat, core or text


class Canvas:
    def __init__(self, name, w, h, bg, fg, desc):
        self.name, self.desc = name, desc
        self.img = Image.new("RGB", (w, h), bg)
        self.d = ImageDraw.Draw(self.img)
        self.fg = fg
        self.secrets = []

    def line(self, x, y, parts, f, fill=None):
        """Draw a sequence of str / S / (str, color) segments; record secrets."""
        for p in parts if isinstance(parts, list) else [parts]:
            color = fill or self.fg
            if isinstance(p, tuple):
                p, color = p
            text = p.text if isinstance(p, S) else p
            self.d.text((x, y), text, font=f, fill=color)
            if isinstance(p, S):
                bb = self.d.textbbox((x, y), text, font=f)
                bb = [int(bb[0]), int(bb[1]), int(bb[2] + 0.999), int(bb[3] + 0.999)]
                self.secrets.append({"category": p.cat, "text": p.text, "core": p.core, "box": bb})
            x += f.getlength(text)
        return x

    def rect(self, box, fill, outline=None):
        self.d.rectangle(box, fill=fill, outline=outline)

    def save(self, outdir, manifest, clean=False):
        path = os.path.join(outdir, "images", self.name + ".png")
        self.img.save(path, optimize=True)
        manifest.append({
            "file": "images/%s.png" % self.name, "description": self.desc,
            "width": self.img.width, "height": self.img.height,
            "expect_clean": clean, "secrets": self.secrets,
        })


# ---------------------------------------------------------------------------
# palettes
# ---------------------------------------------------------------------------
DARK_BG, DARK_FG = (30, 31, 40), (214, 216, 222)
GREEN, YELLOW, RED, BLUE, GREY = (126, 211, 130), (229, 192, 123), (239, 110, 110), (110, 168, 254), (140, 145, 160)
LIGHT_BG, LIGHT_FG = (250, 250, 250), (36, 38, 44)


def terminal(name, desc, rows, w=2200, size=26, bg=DARK_BG, fg=DARK_FG, title=None, top=70):
    lh = int(size * 1.45)
    h = top + 30 + lh * len(rows)
    c = Canvas(name, w, h, bg, fg, desc)
    c.rect((0, 0, w, 52), fill=(48, 50, 62) if bg == DARK_BG else (225, 225, 230))
    for i, col in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        c.d.ellipse((20 + i * 34, 16, 40 + i * 34, 36), fill=col)
    c.line(w // 2 - 160, 12, title or "zsh — 160×48", font(SANS, 22), fill=GREY)
    f = font(MONO, size)
    y = top
    for row in rows:
        c.line(24, y, row, f)
        y += lh
    return c


def prompt(cmd):
    return [("dev@mbp", GREEN), (" ~/src/app ", BLUE), ("% ", DARK_FG)] + (cmd if isinstance(cmd, list) else [cmd])


# ---------------------------------------------------------------------------
# scenes
# ---------------------------------------------------------------------------
def scenes():
    out = []

    # 1 OpenAI key in shell env + failing request
    k = "sk-proj-" + b62(48)
    out.append((terminal("01_terminal_openai_key", "terminal: exported OpenAI key, python traceback", [
        prompt(["export OPENAI_API_KEY=", S(k, "api_key", k[8:])]),
        prompt("python scripts/summarize.py --model gpt-4o"),
        [("Traceback (most recent call last):", RED)],
        '  File "scripts/summarize.py", line 42, in <module>',
        "    resp = client.chat.completions.create(model=args.model)",
        [("openai.AuthenticationError: Error code: 401 - Incorrect API key provided: ", RED),
         S(k[:12] + "*" * 20 + k[-4:], "api_key", k[:12])],
        prompt(""),
    ]), False))

    # 2 Anthropic key in curl
    k = "sk-ant-api03-" + b64url(56)
    out.append((terminal("02_terminal_anthropic_curl", "terminal: curl with x-api-key header (Anthropic key)", [
        prompt("curl https://api.anthropic.com/v1/messages \\"),
        ['     -H "x-api-key: ', S(k, "api_key", k[13:]), '" \\'],
        '     -H "anthropic-version: 2023-06-01" -d @req.json',
        [('{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}', YELLOW)],
        prompt(""),
    ], w=2400), False))

    # 3 GitHub token in remote URL + gh output
    t1, t2 = "ghp_" + b62(36), "ghp_" + b62(36)
    out.append((terminal("03_terminal_github_token", "terminal: git remote with embedded ghp_ token, gh auth status", [
        prompt("git remote -v"),
        ["origin  https://", S(t1, "api_key", t1[4:]), "@github.com/acme/web.git (fetch)"],
        prompt("gh auth status"),
        "github.com",
        "  ✓ Logged in to github.com account octo-dev (keyring)",
        ["  - Token: ", S(t2, "api_key", t2[4:])],
        "  - Token scopes: 'gist', 'read:org', 'repo', 'workflow'",
    ], w=2300), False))

    # 4 AWS credentials file
    ak, sk = "AKIA" + r(string.ascii_uppercase + "234567", 16), b64(40)
    out.append((terminal("04_terminal_aws_credentials", "terminal: cat ~/.aws/credentials (AKIA + secret)", [
        prompt("cat ~/.aws/credentials"),
        "[default]",
        ["aws_access_key_id = ", S(ak, "api_key", ak[4:])],
        ["aws_secret_access_key = ", S(sk, "assignment")],
        "region = us-east-1",
    ], w=1800), False))

    # 5 Google API key in JS config (light editor)
    gk = "AIza" + b64url(35)
    c = terminal("05_editor_google_key", "light editor: firebase config with AIza key", [
        [("// src/firebase.ts", GREY)],
        [("const ", BLUE), "firebaseConfig = {"],
        ['  apiKey: "', S(gk, "api_key", gk[4:]), '",'],
        '  authDomain: "acme-demo.firebaseapp.com",',
        '  projectId: "acme-demo",',
        "};",
    ], w=1700, bg=LIGHT_BG, fg=LIGHT_FG, title="firebase.ts — acme-web")
    out.append((c, False))

    # 6 JWT bearer
    j = jwt()
    out.append((terminal("06_terminal_jwt_bearer", "terminal: curl with Authorization: Bearer JWT", [
        prompt("curl -s https://api.example.com/v2/me \\"),
        ['  -H "Authorization: Bearer ', S(j, "api_key", j[37:]), '"'],
        [('{"error":"token_expired","status":401}', RED)],
    ], w=2880, size=24), False))

    # 7 .env pane (editor, dark)
    db_pw, sess, stripe, pw = b62(18), hexs(64), "sk_live_" + b62(24), "Tr0ub4dor&3-horse"
    rows = [
        [("# .env.local — DO NOT COMMIT", GREY)],
        ["NODE_ENV=development"],
        ["DATABASE_URL=", S("postgres://app:%s@db.internal:5432/app" % db_pw, "assignment", db_pw)],
        ["REDIS_HOST=", S("10.0.12.7", "internal_host")],
        ["STRIPE_SECRET_KEY=", S(stripe, "api_key", stripe[8:])],
        ["SESSION_SECRET=", S(sess, "high_entropy")],
        ["ADMIN_PASSWORD=", S(pw, "assignment")],
        ["SMTP_USER=", S("noreply@acme-mail.com", "email")],
        ["API_KEY=", S("k9X2-pQ7m-Lr4T-z8Wc", "assignment")],
        ["PORT=3000"],
    ]
    out.append((terminal("07_editor_env_file", ".env pane in a dark editor (many assignment kinds)", rows,
                         w=1900, title=".env.local — acme-api"), False))

    # 8 private key
    body = [b64(64) for _ in range(5)] + [b64(28) + "=="]
    rows = [prompt("cat ~/.ssh/deploy_key"), [S("-----BEGIN OPENSSH PRIVATE KEY-----", "private_key", "BEGIN OPENSSH PRIVATE")]]
    rows += [[S(b, "private_key", b)] for b in body]
    rows += [[S("-----END OPENSSH PRIVATE KEY-----", "private_key", "END OPENSSH PRIVATE")], prompt("")]
    out.append((terminal("08_terminal_private_key", "terminal: cat of an OpenSSH private key block", rows, w=1500), False))

    # 9 high-entropy tokens without a known prefix
    h40, h64u, b44, u32 = hexs(40), hexs(64, upper=True), b64(42) + "==", b64url(32)
    out.append((terminal("09_terminal_high_entropy", "terminal: unknown-format random tokens (hex/base64/url-safe)", [
        prompt("./bin/provision --verbose"),
        ["[12:01:07] issued device credential ", S(h40, "high_entropy")],
        ["[12:01:07] signing digest ", S(h64u, "high_entropy")],
        ["[12:01:08] wrapped data key ", S(b44, "high_entropy")],
        ["[12:01:08] webhook nonce ", S(u32, "high_entropy")],
        "[12:01:09] provisioning complete in 1.84s",
    ], w=2400), False))

    # 10 dashboard (light) with emails/phones/hosts
    out.append((dashboard(), False))

    # 11 email client
    out.append((email_client(), False))

    # 12 international phone numbers
    out.append((phones(), False))

    # 13 card numbers
    out.append((checkout(), False))

    # 14 internal hosts: docker / nginx logs
    out.append((terminal("14_terminal_internal_hosts", "terminal: dev server + logs with internal hosts/IPs", [
        prompt("npm run dev"),
        ["  ➜  Local:   http://", S("localhost:3000", "internal_host"), "/"],
        ["  ➜  Network: http://", S("192.168.1.24:3000", "internal_host"), "/"],
        ["[proxy] upstream ", S("payments.internal", "internal_host"), " resolved to ", S("10.4.0.17", "internal_host")],
        ["[proxy] fallback ", S("172.20.3.9:8443", "internal_host"), " healthy"],
        ["[mdns]  printer at ", S("officejet-3f.local", "internal_host")],
        ["[db]    connected to ", S("127.0.0.1:5432", "internal_host")],
    ], w=2000), False))

    # 15 stack trace with token in URL query + internal host
    tok = b62(32)
    out.append((terminal("15_terminal_stacktrace_url_token", "terminal: Node stack trace, token in URL query string", [
        [("Error: Request failed with status code 403", RED)],
        ["    at GET https://", S("billing.corp", "internal_host"), "/v1/export?access_token=", S(tok, "assignment")],
        "    at processTicksAndRejections (node:internal/process/task_queues:95:5)",
        "    at async exportInvoices (/srv/app/jobs/export.js:31:17)",
    ], w=2600), False))

    # 16 YAML config with NAME: value lines
    pw2, cs = "correct-horse-battery", b62(30)
    out.append((terminal("16_editor_yaml_secrets", "light editor: config.yaml with password:/client_secret: lines", [
        "database:",
        ["  host: ", S("pg-primary.internal", "internal_host")],
        "  user: app",
        ["  password: ", S(pw2, "assignment")],
        "oauth:",
        ["  client_id: ", S("acme-web-prod", "assignment")],
        ["  client_secret: ", S(cs, "assignment")],
    ], w=1500, bg=LIGHT_BG, fg=LIGHT_FG, title="config.yaml"), False))

    # 17 slack + stripe tokens in logs
    sl = "xoxb-" + "%d-%d-" % (rng.randint(10**11, 10**12), rng.randint(10**11, 10**12)) + b62(24)
    rk = "rk_test_" + b62(24)
    out.append((terminal("17_terminal_slack_stripe", "terminal: worker log leaking Slack bot token + Stripe key", [
        ["worker.1 | notifier: using token ", S(sl, "api_key", sl[-24:])],
        ["worker.1 | stripe: restricted key ", S(rk, "api_key", rk[8:])],
        "worker.1 | job 8812 finished (14 events)",
    ], w=2400), False))

    # 18 dark grafana-like dashboard
    out.append((dark_dashboard(), False))

    # 19 JSON API response
    at, rt = jwt(), b64url(40)
    out.append((terminal("19_terminal_json_tokens", "terminal: JSON OAuth response (access/refresh tokens, email)", [
        prompt("http POST :8080/oauth/token grant_type=password"),
        "{",
        ['  "access_token": "', S(at, "api_key", at[37:]), '",'],
        ['  "refresh_token": "', S(rt, "high_entropy"), '",'],
        '  "token_type": "Bearer",',
        ['  "email": "', S("maria.garcia@example.org", "email"), '",'],
        '  "expires_in": 3600',
        "}",
    ], w=2880, size=24), False))

    # 20 clean prose/code
    out.append((terminal("20_clean_code", "CLEAN: editor with ordinary code and comments", [
        [("# Compute the moving average of a list of measurements.", GREY)],
        [("def ", BLUE), "moving_average(values, window_size):"],
        '    """Return a list with the average of each sliding window."""',
        "    if window_size <= 0:",
        '        raise ValueError("window size must be positive")',
        "    result = list()",
        "    for index in range(len(values) - window_size + 1):",
        "        chunk = values[index : index + window_size]",
        "        result.append(sum(chunk) / window_size)",
        "    return result",
    ], w=1900, bg=LIGHT_BG, fg=LIGHT_FG, title="stats.py"), True))

    # 21 clean test run
    out.append((terminal("21_clean_test_run", "CLEAN: terminal with a passing test run", [
        prompt("npm test"),
        "> acme-web@1.4.2 test",
        "> vitest run",
        [(" ✓ ", GREEN), "src/utils/format.test.ts (12 tests) 31ms"],
        [(" ✓ ", GREEN), "src/components/Button.test.tsx (8 tests) 104ms"],
        " Test Files  2 passed (2)",
        "      Tests  20 passed (20)",
        "   Duration  1.92s",
    ], w=1800), True))

    # 22 non-retina (1x) small font
    k = "sk-" + b62(40)
    out.append((terminal("22_terminal_1x_small_font", "1x (non-retina) terminal, 13px font, key + email", [
        prompt(["export OPENAI_API_KEY=", S(k, "api_key", k[3:])]),
        ["git config user.email ", S("dev.ops@acme-corp.io", "email")],
        ["ssh deploy@", S("10.0.0.5", "internal_host")],
    ], w=900, size=13, top=40), False))

    # 23/24 full-screen (latency + realism)
    out.append((fullscreen_terminal(), False))
    out.append((fullscreen_dashboard(), False))

    # 25 kubernetes secret
    out.append((terminal("25_terminal_k8s_secret", "terminal: kubectl get secret -o yaml (base64 data)", k8s_rows(), w=2000), False))

    # 26 Python code with assignment secrets (light)
    pk = b62(32)
    out.append((terminal("26_editor_python_secrets", "light editor: python settings with secret assignments", [
        [("# settings.py", GREY)],
        ["SECRET_KEY = '", S(pk, "assignment"), "'"],
        ["DB_PASSWORD = \"", S("s3cr3t!Passw0rd", "assignment"), "\""],
        ["ALLOWED_HOSTS = ['", S("app.internal", "internal_host"), "', '", S("localhost", "internal_host"), "']"],
        "DEBUG = False",
    ], w=1700, bg=LIGHT_BG, fg=LIGHT_FG, title="settings.py"), False))
    return out


def k8s_rows():
    vals = [(k, base64.b64encode(v.encode()).decode()) for k, v in [
        ("password", "p@" + b62(14)), ("api-token", b62(24)), ("username", "svc-billing")]]
    rows = [prompt("kubectl get secret billing-creds -o yaml"), "apiVersion: v1", "data:"]
    for k, v in vals:
        rows.append(["  %s: " % k, S(v, "assignment")])
    rows += ["kind: Secret", "metadata:", "  name: billing-creds", "  namespace: payments"]
    return rows


def dashboard():
    w, h = 2400, 1300
    c = Canvas("10_dashboard_users", w, h, (244, 245, 248), LIGHT_FG, "light admin dashboard: user table with emails/phones/hosts")
    c.rect((0, 0, 300, h), fill=(32, 36, 52))
    fb, f, fs = font(BOLD, 30), font(SANS, 24), font(SANS, 22)
    for i, item in enumerate(["Overview", "Users", "Billing", "Settings"]):
        c.line(40, 120 + i * 60, item, f, fill=(200, 205, 220))
    c.line(360, 40, "Users", fb)
    c.rect((360, 110, w - 60, 300), fill=(255, 255, 255), outline=(220, 222, 230))
    c.line(390, 130, "Cluster status", font(BOLD, 24))
    c.line(390, 180, ["Primary API: ", S("api-gw.internal:8443", "internal_host"), "   ✓ healthy"], fs)
    c.line(390, 230, ["Replica: ", S("10.12.3.44", "internal_host"), "   ✓ healthy"], fs)
    c.rect((360, 340, w - 60, h - 60), fill=(255, 255, 255), outline=(220, 222, 230))
    cols = [390, 760, 1340, 1820]
    for x, t in zip(cols, ["Name", "Email", "Phone", "Plan"]):
        c.line(x, 365, t, font(BOLD, 24))
    people = [
        ("Aiko Tanaka", "aiko.tanaka@example.jp", "+81 3-1234-5678", "Team"),
        ("Liam O'Connor", "liam.oconnor@example.ie", "+353 1 555 0142", "Pro"),
        ("Sofia Rossi", "sofia.rossi@example.it", "+39 06 6982 1234", "Free"),
        ("Rahul Mehta", "rahul.mehta@example.in", "+91 98765 43210", "Team"),
        ("Chen Wei", "chen.wei@example.cn", "+86 10 6552 9988", "Pro"),
        ("Grace Lim", "grace.lim@example.sg", "+65 9123 4567", "Enterprise"),
    ]
    y = 430
    for name, em, ph, plan in people:
        c.line(cols[0], y, name, f)
        c.line(cols[1], y, S(em, "email"), f)
        c.line(cols[2], y, S(ph, "phone"), f)
        c.line(cols[3], y, plan, f)
        y += 70
    return c


def email_client():
    w, h = 2000, 1100
    c = Canvas("11_email_client", w, h, (255, 255, 255), LIGHT_FG, "email client: headers + signature with phone")
    fb, f, fs = font(BOLD, 28), font(SANS, 24), font(SANS, 22)
    c.rect((0, 0, w, 70), fill=(238, 240, 244))
    c.line(30, 20, "Inbox  ›  Re: staging credentials", font(SANS, 24), fill=GREY)
    c.line(40, 110, "Re: staging credentials", fb)
    c.line(40, 180, ["From: Priya Nair <", S("priya.nair@globex-corp.com", "email"), ">"], fs)
    c.line(40, 220, ["To: ", S("ops-team@globex-corp.com", "email"), ", ", S("j.smith@globex-corp.com", "email")], fs)
    c.line(40, 260, "Date: Tue, 8 Dec 2026 at 09:14", fs)
    c.rect((40, 310, w - 40, 312), fill=(225, 227, 232))
    y = 350
    for row in [
        "Hi team,",
        "the staging box is back up. You can reach it on the VPN:",
        ["    ", S("staging-01.corp", "internal_host"), "  (", S("10.20.30.40", "internal_host"), ")"],
        ["Login password for the shared account is ", S("Wint3r!s-C0ming", "assignment"), " until Friday."],
        "Thanks,",
        "Priya",
        ["Mobile: ", S("+44 7700 900123", "phone"), "   Office: ", S("+1 (415) 555-0199", "phone")],
    ]:
        c.line(40, y, row, f)
        y += 58
    return c


def phones():
    nums = [
        "+65 9123 4567", "+44 20 7946 0958", "+1 (212) 555-0147", "+49 30 901820",
        "+81 90-1234-5678", "+91 98765 43210", "+33 1 42 68 53 00", "+61 2 9374 4000",
        "+55 11 91234-5678", "+27 21 555 0123", "+971 4 555 0199", "+52 55 5555 0123",
        "020 7946 0958", "(02) 9374 4000", "0049 89 1234567", "+86 138 0013 8000",
    ]
    w, h = 2100, 140 + 64 * (len(nums) // 2 + 1)
    c = Canvas("12_contacts_international_phones", w, h, (255, 255, 255), LIGHT_FG, "contacts list: international phone formats")
    f = font(SANS, 26)
    c.line(40, 30, "Regional support contacts", font(BOLD, 30))
    countries = ["Singapore", "UK", "US", "Germany", "Japan", "India", "France", "Australia",
                 "Brazil", "South Africa", "UAE", "Mexico", "UK (national)", "Sydney (national)", "Munich (00 prefix)", "China"]
    for i, (n, ctry) in enumerate(zip(nums, countries)):
        x = 40 + (i % 2) * 1040
        y = 110 + (i // 2) * 64
        c.line(x, y, [ctry + ":  ", S(n, "phone")], f)
    return c


def checkout():
    w, h = 1800, 900
    c = Canvas("13_checkout_cards", w, h, (250, 250, 252), LIGHT_FG, "billing page: card numbers (Luhn-valid test PANs)")
    fb, f = font(BOLD, 30), font(SANS, 26)
    c.line(60, 40, "Payment methods", fb)
    cards = [("Visa", "4111 1111 1111 1111"), ("Mastercard", "5500-0000-0000-0004"),
             ("Amex", "3782 822463 10005"), ("Visa (no spaces)", "4012888888881881")]
    y = 130
    for brand, num in cards:
        c.rect((60, y - 20, w - 60, y + 110), fill=(255, 255, 255), outline=(222, 224, 230))
        c.line(100, y, brand, font(BOLD, 24))
        c.line(100, y + 46, ["Card number  ", S(num, "card")], f)
        c.line(1200, y + 46, "Exp 12/29", f)
        y += 170
    return c


def dark_dashboard():
    w, h = 2400, 1000
    bg = (17, 18, 23)
    c = Canvas("18_dark_dashboard_hosts", w, h, bg, (204, 204, 220), "dark Grafana-style dashboard with hosts, IPs, on-call email")
    fb, f = font(BOLD, 28), font(SANS, 24)
    c.line(40, 30, "Service health — production", fb)
    panels = [
        ("ingress", [S("10.0.1.10", "internal_host"), "  p99 182ms"]),
        ("auth", [S("auth.svc.internal", "internal_host"), "  p99 41ms"]),
        ("queue", [S("192.168.40.2:5672", "internal_host"), "  lag 12"]),
        ("cache", [S("redis-0.cache.local", "internal_host"), "  hit 97%"]),
    ]
    for i, (name, row) in enumerate(panels):
        x, y = 40 + (i % 2) * 1180, 110 + (i // 2) * 380
        c.rect((x, y, x + 1140, y + 340), fill=(30, 32, 40), outline=(55, 58, 70))
        c.line(x + 30, y + 24, name, font(BOLD, 24), fill=(170, 175, 190))
        c.line(x + 30, y + 80, row, f)
        pts = [(x + 30 + j * 36, y + 280 - rng.randint(10, 140)) for j in range(30)]
        c.d.line(pts, fill=(115, 191, 105), width=3)
    c.line(40, 900, ["On-call: ", S("sre-oncall@acme-corp.io", "email"), "   Pager: ", S("+1 646 555 0175", "phone")], f)
    return c


def fullscreen_terminal():
    k1, k2 = "sk-ant-api03-" + b64url(48), "ghp_" + b62(36)
    rows = [prompt("npm run build && npm run deploy")]
    for i in range(14):
        rows.append("  dist/assets/chunk-%s.js   %5.1f kB │ gzip: %4.1f kB" % (hexs(8), rng.uniform(1, 400), rng.uniform(1, 90)))
    rows += [
        [("✓ built in 4.21s", GREEN)],
        ["deploy: pushing to ", S("registry.internal:5000", "internal_host"), "/web:1.4.2"],
        ["deploy: using ANTHROPIC_API_KEY=", S(k1, "api_key", k1[13:])],
        ["deploy: GITHUB_TOKEN=", S(k2, "api_key", k2[4:])],
        ["deploy: notifying ", S("release-bot@acme-corp.io", "email")],
    ]
    for i in range(20):
        rows.append("[%02d:%02d:%02d] info  rollout step %d/20: replicas updated, waiting for readiness probe" % (
            14, 2 + i // 10, (i * 7) % 60, i + 1))
    rows.append(prompt(""))
    c = terminal("23_fullscreen_terminal", "FULL SCREEN 2880x1800 retina terminal (build + deploy log)", rows, w=2880, size=24)
    full = Canvas(c.name, 2880, 1800, DARK_BG, DARK_FG, c.desc)
    full.img.paste(c.img.crop((0, 0, 2880, min(1800, c.img.height))), (0, 0))
    full.secrets = c.secrets
    return full


def fullscreen_dashboard():
    w, h = 2880, 1800
    c = Canvas("24_fullscreen_dashboard", w, h, (244, 245, 248), LIGHT_FG, "FULL SCREEN 2880x1800 retina admin dashboard")
    c.rect((0, 0, w, 80), fill=(255, 255, 255), outline=(225, 227, 232))
    c.line(40, 24, "acme cloud console", font(BOLD, 28))
    c.rect((0, 80, 340, h), fill=(32, 36, 52))
    f, fb = font(SANS, 24), font(BOLD, 26)
    for i, item in enumerate(["Dashboard", "Deployments", "Databases", "API keys", "Team", "Billing", "Audit log"]):
        c.line(40, 130 + i * 64, item, f, fill=(200, 205, 220))
    c.line(400, 120, "API keys", font(BOLD, 34))
    c.rect((400, 190, w - 60, 700), fill=(255, 255, 255), outline=(220, 222, 230))
    for x, t in zip([440, 900, 2000, 2400], ["Name", "Key", "Created", "Last used"]):
        c.line(x, 215, t, fb)
    keys = [("ci-pipeline", "sk-" + b62(40)), ("staging", "sk-" + b62(40)), ("local-dev", "sk-" + b62(40)),
            ("analytics", "AKIA" + r(string.ascii_uppercase + "234567", 16)), ("maps", "AIza" + b64url(35))]
    y = 290
    for name, k in keys:
        c.line(440, y, name, f)
        pre = 4 if k.startswith(("AKIA", "AIza")) else 3
        c.line(900, y, S(k, "api_key", k[pre:]), font(MONO, 22))
        c.line(2000, y, "2026-11-%02d" % rng.randint(1, 28), f)
        c.line(2400, y, "%d min ago" % rng.randint(2, 59), f)
        y += 80
    c.rect((400, 760, 1620, 1740), fill=(255, 255, 255), outline=(220, 222, 230))
    c.line(440, 790, "Team", fb)
    team = [("Owner", "olivia.brown@example.com"), ("Admin", "noah.wilson@example.com"),
            ("Developer", "emma.davis@example.com"), ("Billing", "ap@acme-corp.io")]
    y = 860
    for role, em in team:
        c.line(440, y, role, f)
        c.line(760, y, S(em, "email"), f)
        y += 70
    c.line(440, y + 20, ["Support line: ", S("+1 (650) 555-0123", "phone")], f)
    c.rect((1680, 760, w - 60, 1740), fill=(255, 255, 255), outline=(220, 222, 230))
    c.line(1720, 790, "Databases", fb)
    y = 860
    for host in ["db-primary.internal:5432", "db-replica.internal:5432", "10.8.0.21:6379"]:
        c.line(1720, y, S(host, "internal_host"), f)
        y += 70
    c.line(1720, y + 20, "All systems operational. Next maintenance window: Sunday.", f)
    return c


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "corpus"))
    a = ap.parse_args()
    os.makedirs(os.path.join(a.out, "images"), exist_ok=True)
    manifest = []
    for c, clean in scenes():
        c.save(a.out, manifest, clean)
    with open(os.path.join(a.out, "manifest.json"), "w") as f:
        json.dump({"generator": "tools/gen_corpus.py", "seed": 20261220, "images": manifest}, f, indent=1)
    n = sum(len(m["secrets"]) for m in manifest)
    print("wrote %d images, %d planted secrets → %s" % (len(manifest), n, a.out))


if __name__ == "__main__":
    main()
