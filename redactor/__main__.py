"""Command line interface.

  python3 -m redactor IN.png -o OUT.png      # redact a file, JSON summary on stdout
  python3 -m redactor scan-text FILE|-       # run the rule engine on plain text
  python3 -m redactor paste-safe             # macOS: clean the clipboard image (shortcut action)
  python3 -m redactor cleanup                # delete an expired undo stash

Exit codes: 0 ok (clean or redacted), 2 OCR failure / fail-closed (no output
written), 1 usage or I/O error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import core, rules
from .ocr import OCRError


def _cmd_redact(argv):
    ap = argparse.ArgumentParser(prog="redactor", description="Redact secrets from a screenshot (image in → PNG out).")
    ap.add_argument("input")
    ap.add_argument("-o", "--output", help="output PNG (default: INPUT.redacted.png)")
    ap.add_argument("--backend", choices=["tesseract", "vision"], help="OCR backend (default: vision on macOS, else tesseract)")
    ap.add_argument("--compact", action="store_true", help="single-line JSON")
    a = ap.parse_args(argv)
    out = a.output or os.path.splitext(a.input)[0] + ".redacted.png"
    if os.path.abspath(out) == os.path.abspath(a.input):
        print("refusing to overwrite the input in place; choose another -o", file=sys.stderr)
        return 1
    try:
        info = core.redact_file(a.input, out, a.backend)
    except OCRError as e:
        print(json.dumps({"status": "error", "error": str(e), "output": None}), flush=True)
        print("ERROR: OCR failed, nothing written (fail closed): %s" % e, file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print(json.dumps({"status": "error", "error": str(e), "output": None}), flush=True)
        print("ERROR: %s" % e, file=sys.stderr)
        return 1
    print(json.dumps(info, ensure_ascii=False, indent=None if a.compact else 2))
    return 0


def _cmd_scan_text(argv):
    ap = argparse.ArgumentParser(prog="redactor scan-text")
    ap.add_argument("file", help="text file, or - for stdin")
    a = ap.parse_args(argv)
    text = sys.stdin.read() if a.file == "-" else open(a.file, encoding="utf-8", errors="replace").read()
    hits = rules.scan_text(text)
    s = rules.summarize(hits)
    s["message"] = rules.human_summary(s["by_category"])
    s["hits"] = [{"rule": h.rule, "category": h.category, "line": h.line + 1, "start": h.start,
                  "end": h.end, "masked": h.masked()} for h in hits]
    print(json.dumps(s, ensure_ascii=False, indent=2))
    return 0


def _cmd_paste_safe(argv):
    from . import pastesafe

    ap = argparse.ArgumentParser(prog="redactor paste-safe")
    ap.add_argument("--backend", choices=["tesseract", "vision"])
    a = ap.parse_args(argv)
    try:
        res = pastesafe.paste_safe(pastesafe.MacClipboard(), backend=a.backend)
    except Exception as e:  # noqa: BLE001
        res = {"status": "error", "title": "⚠️ Screenshot redactor failed", "message": str(e)[:200]}
    print(json.dumps(res, ensure_ascii=False))
    return 2 if res["status"] == "error" else 0


def _cmd_cleanup(argv):
    from . import pastesafe

    pastesafe.cleanup()
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    cmds = {"scan-text": _cmd_scan_text, "paste-safe": _cmd_paste_safe, "cleanup": _cmd_cleanup}
    if argv and argv[0] in cmds:
        return cmds[argv[0]](argv[1:])
    if argv and argv[0] == "redact":
        argv = argv[1:]
    return _cmd_redact(argv)


if __name__ == "__main__":
    sys.exit(main())
