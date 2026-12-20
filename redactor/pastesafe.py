"""The "paste-safe" shortcut action: clean the clipboard image in place.

One press:
  * clipboard holds an image → OCR + redact.  Secrets found → clipboard is
    replaced by the redacted PNG; the original is stashed for UNDO_WINDOW
    seconds.  Nothing found → clipboard untouched ("clean").
  * OCR fails → FAIL CLOSED: the clipboard image is replaced by a warning
    text, so a following ⌘V cannot paste the unredacted screenshot.  The
    original is stashed (undo restores it deliberately).
Second press within UNDO_WINDOW, while the clipboard still holds what we put
there (same pasteboard changeCount) → the original is restored.

The clipboard is abstracted (:class:`Clipboard`) so the state machine is
tested on Linux with a fake; ``MacClipboard`` talks to NSPasteboard through
the compiled Swift helper.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from typing import Callable, Optional

from . import core
from .ocr import OCRError, helper_path

UNDO_WINDOW = int(os.environ.get("VCC_UNDO_WINDOW", "60"))  # seconds
FAIL_TEXT = (
    "[screenshot-redactor] OCR failed — the screenshot was NOT pasted because it "
    "could not be checked for secrets. Press the shortcut again to restore the original."
)


class Clipboard:
    def change_count(self) -> int:
        raise NotImplementedError

    def read_image(self, path: str) -> bool:
        """Write the clipboard image as PNG to ``path``; False if no image."""
        raise NotImplementedError

    def write_image(self, path: str) -> int:
        """Put the PNG at ``path`` on the clipboard; return new change count."""
        raise NotImplementedError

    def write_text(self, text: str) -> int:
        raise NotImplementedError


class MacClipboard(Clipboard):
    def __init__(self, helper: Optional[str] = None):
        self.helper = helper or helper_path()

    def _run(self, *args, stdin: Optional[bytes] = None):
        return subprocess.run([self.helper, *args], input=stdin, capture_output=True, timeout=10)

    def _count(self, p) -> int:
        if p.returncode != 0:
            raise RuntimeError("helper failed: %s" % p.stderr.decode(errors="replace"))
        return int(p.stdout.decode().strip().splitlines()[-1])

    def change_count(self) -> int:
        return self._count(self._run("clip-count"))

    def read_image(self, path: str) -> bool:
        p = self._run("clip-read", path)
        if p.returncode == 3:
            return False
        self._count(p)
        return True

    def write_image(self, path: str) -> int:
        return self._count(self._run("clip-write-image", path))

    def write_text(self, text: str) -> int:
        return self._count(self._run("clip-write-text", stdin=text.encode()))


def default_state_dir() -> str:
    base = os.environ.get("VCC_STATE_DIR")
    if base:
        return base
    if os.uname().sysname == "Darwin":
        return os.path.expanduser("~/Library/Caches/screenshot-redactor")
    return os.path.join(os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir(), "screenshot-redactor-%d" % os.getuid())


class Stash:
    """Original image + state for undo.  Private dir, 0600 files."""

    def __init__(self, state_dir: str):
        self.dir = state_dir
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self.state_path = os.path.join(self.dir, "state.json")
        self.orig_path = os.path.join(self.dir, "original.png")

    def load(self) -> Optional[dict]:
        try:
            with open(self.state_path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def save(self, src_png: str, change_count: int, now: float, kind: str) -> None:
        shutil.move(src_png, self.orig_path)
        os.chmod(self.orig_path, 0o600)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"change_count": change_count, "time": now, "kind": kind}, f)
        os.replace(tmp, self.state_path)

    def clear(self) -> None:
        for p in (self.state_path, self.orig_path):
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass

    def expire(self, now: float, window: int) -> None:
        st = self.load()
        if st is not None and now - st.get("time", 0) > window:
            self.clear()
        elif st is None and os.path.exists(self.orig_path):
            self.clear()


def paste_safe(
    cb: Clipboard,
    state_dir: Optional[str] = None,
    now: Callable[[], float] = time.time,
    backend: Optional[str] = None,
    window: Optional[int] = None,
) -> dict:
    window = UNDO_WINDOW if window is None else window
    stash = Stash(state_dir or default_state_dir())
    t = now()
    stash.expire(t, window)

    # --- undo -----------------------------------------------------------
    st = stash.load()
    if st is not None and os.path.exists(stash.orig_path) and cb.change_count() == st["change_count"]:
        cb.write_image(stash.orig_path)
        stash.clear()
        return {"status": "restored", "title": "Original restored",
                "message": "Clipboard holds the ORIGINAL (unredacted) screenshot again."}

    # --- new redaction --------------------------------------------------
    work = tempfile.mkdtemp(prefix="vcc-", dir=stash.dir)
    try:
        src = os.path.join(work, "in.png")
        dst = os.path.join(work, "out.png")
        if not cb.read_image(src):
            return {"status": "no_image", "title": "No image on clipboard",
                    "message": "Take a screenshot to the clipboard first (⌃⇧⌘4)."}
        try:
            info = core.redact_file(src, dst, backend)
        except Exception as e:  # noqa: BLE001 — anything at all → fail closed
            cc = cb.write_text(FAIL_TEXT)
            stash.save(src, cc, t, "failed")
            return {"status": "error", "title": "⚠️ Screenshot NOT checked — withheld",
                    "message": "OCR failed (%s). Clipboard cleared; press again within %ds to restore the original."
                    % (str(e)[:160], window), "error": str(e)}
        if info["status"] == "clean":
            return {"status": "clean", "title": "Screenshot clean",
                    "message": "Nothing sensitive found — clipboard untouched.", "summary": info}
        cc = cb.write_image(dst)
        stash.save(src, cc, t, "redacted")
        return {"status": "redacted", "title": info["message"],
                "message": "Redacted image is on the clipboard — paste with ⌘V. Press again within %ds to undo." % window,
                "summary": info}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def cleanup(state_dir: Optional[str] = None, now: Callable[[], float] = time.time,
            window: Optional[int] = None) -> None:
    """Delete an expired stashed original (called by a timer after the window)."""
    Stash(state_dir or default_state_dir()).expire(now(), UNDO_WINDOW if window is None else window)
