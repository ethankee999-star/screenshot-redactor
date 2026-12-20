"""The shortcut state machine: redact / clean / undo / fail-closed, with a fake clipboard."""
import os
import shutil

import pytest
from PIL import Image, ImageDraw, ImageFont

from redactor import pastesafe

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MONO = os.path.join(ROOT, "corpus", "fonts", "DejaVuSansMono.ttf")


class FakeClipboard(pastesafe.Clipboard):
    def __init__(self, tmp):
        self.tmp, self.cc, self.kind, self.data = tmp, 100, None, None

    def set_image_file(self, path):
        self.kind, self.data = "image", open(path, "rb").read()
        self.cc += 1

    def change_count(self):
        return self.cc

    def read_image(self, path):
        if self.kind != "image":
            return False
        open(path, "wb").write(self.data)
        return True

    def write_image(self, path):
        self.set_image_file(path)
        return self.cc

    def write_text(self, text):
        self.kind, self.data = "text", text
        self.cc += 1
        return self.cc


def shot(path, text):
    img = Image.new("RGB", (1200, 120), (30, 31, 40))
    ImageDraw.Draw(img).text((20, 40), text, font=ImageFont.truetype(MONO, 26), fill=(214, 216, 222))
    img.save(path)
    return open(path, "rb").read()


@pytest.fixture
def env(tmp_path):
    cb = FakeClipboard(tmp_path)
    clock = {"t": 1000.0}
    state = str(tmp_path / "state")

    def press(**kw):
        return pastesafe.paste_safe(cb, state_dir=state, now=lambda: clock["t"], backend="tesseract", window=60, **kw)

    return cb, clock, press, state, tmp_path


SECRET = "export OPENAI_API_KEY=sk-proj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z"


def test_redact_then_undo(env):
    cb, clock, press, state, tmp = env
    orig = shot(tmp / "s.png", SECRET)
    cb.set_image_file(tmp / "s.png")
    r = press()
    assert r["status"] == "redacted"
    assert r["title"].startswith("Redacted 1 item")
    assert cb.kind == "image" and cb.data != orig
    redacted = cb.data
    assert Image.open(tmp / "s.png").size == Image.open(__import__("io").BytesIO(redacted)).size
    # stash is private
    assert oct(os.stat(state).st_mode & 0o777) == "0o700"
    assert oct(os.stat(os.path.join(state, "original.png")).st_mode & 0o777) == "0o600"
    clock["t"] += 30
    r = press()
    assert r["status"] == "restored"
    assert cb.data == orig
    assert not os.path.exists(os.path.join(state, "original.png"))


def test_undo_window_expires(env):
    cb, clock, press, state, tmp = env
    shot(tmp / "s.png", SECRET)
    cb.set_image_file(tmp / "s.png")
    assert press()["status"] == "redacted"
    clock["t"] += 61
    r = press()  # window over: re-checks the (already redacted) clipboard instead
    assert r["status"] in ("clean", "redacted")
    assert r["status"] != "restored"
    assert not os.path.exists(os.path.join(state, "original.png")) or r["status"] == "redacted"


def test_cleanup_deletes_expired_original(env):
    cb, clock, press, state, tmp = env
    shot(tmp / "s.png", SECRET)
    cb.set_image_file(tmp / "s.png")
    press()
    assert os.path.exists(os.path.join(state, "original.png"))
    pastesafe.cleanup(state, now=lambda: clock["t"] + 61, window=60)
    assert not os.path.exists(os.path.join(state, "original.png"))


def test_no_undo_after_clipboard_changed(env):
    cb, clock, press, state, tmp = env
    shot(tmp / "s.png", SECRET)
    cb.set_image_file(tmp / "s.png")
    press()
    other = shot(tmp / "o.png", "a new screenshot with nothing secret")
    cb.set_image_file(tmp / "o.png")  # user copied something else
    r = press()
    assert r["status"] == "clean" and cb.data == other


def test_clean_leaves_clipboard_untouched(env):
    cb, clock, press, state, tmp = env
    data = shot(tmp / "s.png", "All 20 tests passed in four seconds")
    cb.set_image_file(tmp / "s.png")
    cc = cb.cc
    r = press()
    assert r["status"] == "clean" and cb.data == data and cb.cc == cc


def test_no_image(env):
    cb, clock, press, state, tmp = env
    cb.write_text("hello")
    assert press()["status"] == "no_image"


def test_ocr_failure_fails_closed_and_undo_restores(env, monkeypatch):
    cb, clock, press, state, tmp = env
    orig = shot(tmp / "s.png", SECRET)
    cb.set_image_file(tmp / "s.png")
    monkeypatch.setenv("VCC_TESSERACT", "/nonexistent/tesseract")
    r = press()
    assert r["status"] == "error"
    assert cb.kind == "text" and "NOT" in cb.data  # image no longer pasteable
    monkeypatch.delenv("VCC_TESSERACT")
    r = press()  # deliberate second press restores the original
    assert r["status"] == "restored" and cb.kind == "image" and cb.data == orig
