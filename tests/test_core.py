"""Image pipeline, CLI, fail-closed and Vision-JSON parsing tests."""
import json
import os
import stat
import subprocess
import sys

import pytest
from PIL import Image, ImageDraw, ImageFont

from redactor import core, ocr
from redactor.ocr import Line, OCRError, Word

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MONO = os.path.join(ROOT, "corpus", "fonts", "DejaVuSansMono.ttf")
KEY = "sk-ant-api03-Qw3rTy9UiOp4AsDfGh7JkLzXcVbNm2"


def make_img(path, lines, size=(1400, 300), bg=(255, 255, 255), fg=(20, 20, 20)):
    img = Image.new("RGB", size, bg)
    d = ImageDraw.Draw(img)
    f = ImageFont.truetype(MONO, 26)
    boxes = []
    for i, t in enumerate(lines):
        d.text((30, 30 + i * 50), t, font=f, fill=fg)
        boxes.append(d.textbbox((30, 30 + i * 50), t, font=f))
    img.save(path)
    return boxes


def run_cli(*args, env=None):
    return subprocess.run([sys.executable, "-m", "redactor", *args], cwd=ROOT, capture_output=True,
                          text=True, env=dict(os.environ, **(env or {})))


# --------------------------------------------------------------------------- geometry
def test_span_to_rect_with_margin():
    words = [Word("API_KEY=", 10, 100, 120, 20), Word(KEY, 140, 100, 400, 20)]
    hits, items, rects = core.find_redactions([Line(words)], 1000, 500)
    assert rects, "key must be found"
    m = core.margin_for(words)
    assert m >= 6
    assert any(r[0] <= 140 - m and r[2] >= 540 + m and r[1] <= 100 - m and r[3] >= 120 + m for r in rects)


def test_split_token_fragments_are_swallowed():
    # OCR split "sk-cPFozUQB..." into three words
    words = [Word("local-dev", 10, 10, 120, 20), Word("sk-", 300, 10, 40, 20), Word("PF", 345, 10, 25, 20),
             Word("ozUQBMa9ydYtGKbeUPgxhFLPE6PH", 375, 10, 400, 20), Word("2026-11-10", 900, 10, 140, 20)]
    _, _, rects = core.find_redactions([Line(words)], 1200, 100)
    assert any(r[0] <= 300 and r[2] >= 775 for r in rects)
    assert not any(r[0] < 130 for r in rects)  # did not swallow the name column


def test_geometric_rows_join_split_blocks():
    # OCR put "PASSWORD:" and its value in different blocks/lines
    l1 = Line([Word("PASSWORD:", 10, 50, 150, 22)])
    l2 = Line([Word("hunter2hunter2", 600, 51, 200, 22)])
    _, _, rects = core.find_redactions([l1, l2], 1000, 200)
    assert any(r[0] <= 600 and r[2] >= 800 for r in rects)


# --------------------------------------------------------------------------- full pipeline (tesseract)
def test_redact_dimensions_and_opaque_fill(tmp_path):
    src, dst = tmp_path / "in.png", tmp_path / "out.png"
    boxes = make_img(src, ["export ANTHROPIC_API_KEY=" + KEY, "nothing to see here"])
    info = core.redact_file(str(src), str(dst), "tesseract")
    out = Image.open(dst).convert("RGB")
    assert out.size == Image.open(src).size
    assert info["status"] == "redacted" and info["by_category"]
    # the whole first line (single OCR word containing the key) is pure black
    x0, y0, x1, y1 = boxes[0]
    key_x0 = x0 + ImageFont.truetype(MONO, 26).getlength("export ")
    region = out.crop((int(key_x0) - 3, y0 - 3, x1 + 3, y1 + 3))
    assert region.getcolors() == [(region.width * region.height, (0, 0, 0))]
    # second line untouched
    x0, y0, x1, y1 = boxes[1]
    assert (0, 0, 0) not in [c for _, c in out.crop((x0, y0, x1, y1)).getcolors(100000)]


def test_clean_image_is_untouched(tmp_path):
    src, dst = tmp_path / "in.png", tmp_path / "out.png"
    make_img(src, ["All tests passed in four seconds", "nothing to report"])
    info = core.redact_file(str(src), str(dst), "tesseract")
    assert info["status"] == "clean"
    assert Image.open(dst).convert("RGB").tobytes() == Image.open(src).convert("RGB").tobytes()


def test_rgba_and_palette_inputs(tmp_path):
    src = tmp_path / "in.png"
    make_img(src, ["token " + KEY])
    for mode in ("RGBA", "P", "L"):
        p = tmp_path / ("m_%s.png" % mode)
        Image.open(src).convert(mode).save(p)
        info = core.redact_file(str(p), str(tmp_path / ("o_%s.png" % mode)), "tesseract")
        assert info["status"] == "redacted", mode
        assert Image.open(tmp_path / ("o_%s.png" % mode)).size == Image.open(src).size


def test_dark_theme(tmp_path):
    src, dst = tmp_path / "in.png", tmp_path / "out.png"
    make_img(src, ["OPENAI_API_KEY=sk-proj-" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z"], bg=(30, 31, 40), fg=(214, 216, 222))
    assert core.redact_file(str(src), str(dst), "tesseract")["status"] == "redacted"


# --------------------------------------------------------------------------- CLI
def test_cli_json_and_exit_code(tmp_path):
    src, dst = tmp_path / "in.png", tmp_path / "out.png"
    make_img(src, ["contact jane.doe@example.com", "server localhost:3000"])
    p = run_cli(str(src), "-o", str(dst), "--backend", "tesseract")
    assert p.returncode == 0, p.stderr
    info = json.loads(p.stdout)
    assert info["by_category"] == {"email": 1, "internal_host": 1}
    assert info["message"] == "Redacted 2 items — 1 email, 1 internal host"
    assert info["width"] == 1400 and info["height"] == 300
    assert "by_rule" in info and "timings" in info
    assert os.path.exists(dst)


def test_cli_refuses_in_place(tmp_path):
    src = tmp_path / "in.png"
    make_img(src, ["x"])
    assert run_cli(str(src), "-o", str(src)).returncode == 1


def test_scan_text_cli(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("API_KEY=abc\nhello\n")
    p = run_cli("scan-text", str(f))
    assert json.loads(p.stdout)["by_category"] == {"assignment": 1}


# --------------------------------------------------------------------------- fail closed
@pytest.fixture
def broken_tesseract(tmp_path):
    exe = tmp_path / "tesseract"
    exe.write_text("#!/bin/sh\necho 'Error opening data file eng.traineddata' >&2\nexit 1\n")
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    return str(exe)


def test_fail_closed_cli(tmp_path, broken_tesseract):
    src, dst = tmp_path / "in.png", tmp_path / "out.png"
    make_img(src, ["token " + KEY])
    dst.write_bytes(b"stale")  # a stale output must be removed, never left behind
    p = run_cli(str(src), "-o", str(dst), "--backend", "tesseract", env={"VCC_TESSERACT": broken_tesseract})
    assert p.returncode == 2
    assert "fail closed" in p.stderr and "OCR failed" in p.stderr
    assert json.loads(p.stdout)["status"] == "error"
    assert not dst.exists()


def test_fail_closed_missing_tesseract(tmp_path):
    src, dst = tmp_path / "in.png", tmp_path / "out.png"
    make_img(src, ["x"])
    p = run_cli(str(src), "-o", str(dst), "--backend", "tesseract", env={"VCC_TESSERACT": "/nonexistent/tesseract"})
    assert p.returncode == 2 and not dst.exists()


def test_fail_closed_garbage_output(tmp_path):
    exe = tmp_path / "tesseract"
    exe.write_text("#!/bin/sh\necho garbage\n")
    exe.chmod(0o755)
    src, dst = tmp_path / "in.png", tmp_path / "out.png"
    make_img(src, ["x"])
    p = run_cli(str(src), "-o", str(dst), "--backend", "tesseract", env={"VCC_TESSERACT": str(exe)})
    assert p.returncode == 2 and not dst.exists()


def test_fail_closed_blind_ocr(tmp_path, monkeypatch):
    """OCR 'succeeds' but reads nothing from an image full of detail → refuse."""
    import random
    rnd = random.Random(1)
    img = Image.new("RGB", (600, 300))
    img.putdata([(rnd.randrange(256),) * 3 for _ in range(600 * 300)])
    monkeypatch.setattr(ocr, "ocr", lambda *a, **k: [])
    with pytest.raises(OCRError):
        core.redact(img, None, "tesseract")
    # a blank image with no text is simply clean
    _, res = core.redact(Image.new("RGB", (600, 300), (255, 255, 255)), None, "tesseract")
    assert res.items == [] and "no text detected" in res.warnings


def test_corrupt_input(tmp_path):
    src, dst = tmp_path / "in.png", tmp_path / "out.png"
    src.write_bytes(b"not a png")
    p = run_cli(str(src), "-o", str(dst))
    assert p.returncode == 1 and not dst.exists()


# --------------------------------------------------------------------------- Vision helper JSON contract
def test_parse_vision_json():
    data = json.dumps({"lines": [{"words": [
        {"text": "API_KEY=", "x": 0.1, "y": 0.2, "w": 0.1, "h": 0.05, "conf": 1},
        {"text": KEY, "x": 0.21, "y": 0.2, "w": 0.5, "h": 0.05, "conf": 1}]}]})
    lines = ocr.parse_vision_json(data, 1000, 400)
    assert lines[0].text == "API_KEY= " + KEY
    w = lines[0].words[1]
    assert (w.x, w.y) == (210, 80) and w.w >= 500 and w.h >= 20


def test_parse_vision_json_bad():
    with pytest.raises(OCRError):
        ocr.parse_vision_json("{not json", 10, 10)


def test_vision_backend_via_fake_helper(tmp_path, monkeypatch):
    helper = tmp_path / "vcc-helper"
    helper.write_text("#!/bin/sh\necho '{\"lines\":[{\"words\":[{\"text\":\"%s\",\"x\":0.1,\"y\":0.1,"
                      "\"w\":0.6,\"h\":0.2}]}]}'\n" % KEY)
    helper.chmod(0o755)
    monkeypatch.setenv("VCC_HELPER", str(helper))
    img = Image.new("RGB", (800, 200), "white")
    out, res = core.redact(img, None, "vision")
    assert res.summary["by_category"] == {"api_key": 1}
    assert out.getpixel((400, 40)) == (0, 0, 0)


def test_vision_helper_missing_fails_closed(monkeypatch, tmp_path):
    monkeypatch.setenv("VCC_HELPER", str(tmp_path / "nope"))
    with pytest.raises(OCRError):
        core.redact(Image.new("RGB", (10, 10)), None, "vision")


# --------------------------------------------------------------------------- banding
def test_band_plan_cuts_on_blank_rows():
    blank = ([False] * 30 + [True] * 10) * 30  # 30 text lines of 30px, 10px gaps
    bands = ocr.plan_bands(blank, core=150, overlap=90)
    assert bands[0][0] == 0 and bands[-1][1] == len(blank)
    for a, b in zip(bands, bands[1:]):
        assert a[1] == b[0]               # cores tile the image
        assert blank[a[1]]                # every cut is on a blank row
        assert a[3] - a[1] <= 2           # so no overlap was needed


def test_band_plan_overlap_without_gaps():
    bands = ocr.plan_bands([False] * 1000, core=150, overlap=90)
    assert all(b[3] - b[1] == 90 for b in bands[:-1])
