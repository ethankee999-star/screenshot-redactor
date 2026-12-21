# screenshot-redactor

A macOS clipboard shortcut that removes secrets from a screenshot before you
paste it into an AI coding agent.

The workflow:

1. Take a screenshot to the clipboard (⌃⇧⌘4).
2. Press **⌃⌥⌘V**. The clipboard image is OCR'd on-device, and anything that
   looks sensitive is covered with an opaque black box. Covered items include
   API keys, tokens, private keys, `KEY=value` secrets, emails, phone numbers,
   card numbers, internal hostnames and high-entropy strings.
3. Paste with ⌘V as usual.

The redacted image has the same pixel size as the original. If nothing
sensitive is found, the clipboard is left untouched. Everything runs locally.
No component opens a network connection (see [No network](#no-network)).

```
redactor/     core pipeline (OCR → rules → fill), CLI, clipboard state machine
  ocr.py        tesseract backend (Linux/tests) + Apple Vision backend (macOS)
  rules.py      secret / PII rule engine
  entropy.py    high-entropy token detector
  core.py       image → redacted image, fail-closed checks
  pastesafe.py  the shortcut action: redact / undo / fail closed
macos/        Hammerspoon binding, Swift helper (Vision OCR + pasteboard), install.sh
tests/        pytest suite
corpus/       26 synthetic screenshots + manifest.json (ground-truth secret boxes) + fonts
tools/        corpus generator, corpus evaluator, bigram-table builder
bench/        entropy-detector stress benchmark
```

## Install

### macOS (the actual shortcut)

Requirements: Python 3, the Xcode Command Line Tools (`xcode-select --install`)
and [Hammerspoon](https://www.hammerspoon.org/).

```sh
git clone <this repo> ~/screenshot-redactor
cd ~/screenshot-redactor
sh macos/install.sh
```

`install.sh` does the following:

1. Creates `.venv/` and installs Pillow, the only runtime Python dependency.
2. Compiles `macos/vcc-helper.swift` into `macos/vcc-helper` with
   `xcrun swiftc -O`. The helper does Apple Vision OCR plus NSPasteboard
   read and write.
3. Runs a self-test: it redacts `corpus/images/01_terminal_openai_key.png`
   with the Vision backend.
4. Writes `~/.hammerspoon/screenshot_redactor.lua`, filling in this repo's
   path and the venv Python. It also appends
   `require("screenshot_redactor")` to `~/.hammerspoon/init.lua` if that line
   isn't already there.

After the script finishes, you still need to:

1. Start Hammerspoon and click its menu-bar icon → **Reload Config**.
2. Allow Hammerspoon notifications (System Settings → Notifications →
   Hammerspoon). Every press reports what it did as a notification.
3. Use it: ⌃⇧⌘4 → **⌃⌥⌘V** → ⌘V. **⌃⌘V** does the same thing (a
   second, simpler binding that is also registered by default).

To change the hotkey, edit `M.hotkey` in
`~/.hammerspoon/screenshot_redactor.lua` and reload the config. The extra
⌃⌘V binding is `M.bindingAlt` in the same file.

Hammerspoon has to be running for the shortcut to work — tick **Launch
Hammerspoon at login** in its Preferences (or add it under System Settings →
General → Login Items).

### Linux / development (tesseract backend)

```sh
python3 -m pip install 'Pillow>=9' pytest
sudo apt-get install tesseract-ocr tesseract-ocr-eng   # or set VCC_TESSERACT=/path/to/tesseract
```

On Linux the tesseract backend is the default. On macOS the default is
`vision`. Override it with `--backend` or `VCC_OCR=tesseract|vision`.

## CLI

```sh
python3 -m redactor IN.png -o OUT.png            # redact a file; JSON summary on stdout
python3 -m redactor IN.png --compact             # writes IN.redacted.png, one-line JSON
python3 -m redactor IN.png --backend tesseract   # force a backend
python3 -m redactor scan-text FILE|-             # rule engine on plain text (no OCR)
python3 -m redactor paste-safe                   # macOS: the shortcut action on the clipboard
python3 -m redactor cleanup                      # delete an expired undo stash
```

The CLI refuses to overwrite the input file in place.

Exit codes:

- `0`: OK. The image was clean or was redacted.
- `2`: OCR failed. The command fails closed and writes no output file.
- `1`: usage or I/O error.

Example output (`python3 -m redactor corpus/images/01_terminal_openai_key.png -o /tmp/r.png`):

```json
{
  "status": "redacted",
  "input": "corpus/images/01_terminal_openai_key.png",
  "output": "/tmp/r.png",
  "width": 2200, "height": 359,
  "backend": "tesseract",
  "words": 49,
  "total": 3,
  "by_category": {"api_key": 2, "assignment": 1},
  "by_rule": {"openai_key": 2, "high_entropy": 1, "sensitive_assignment": 1, "assignment": 2, "env_assignment": 1, "prose_secret": 1},
  "message": "Redacted 3 items — 2 API keys, 1 secret assignment",
  "items": [
    {"rule": "openai_key", "category": "api_key", "masked": "sk-…(56 chars)", "box": [439, 66, 1566, 110]},
    ...
  ],
  "timings": {"ocr_ms": 284.9, "redact_ms": 6.1, "total_ms": 291.0, "wall_ms": 316.4},
  "warnings": []
}
```

- `status` is one of `redacted`, `clean` or `error`.
- Secrets never appear in the output. `masked` keeps only a short prefix and
  the length.
- `box` is `[x0, y0, x1, y1]` in input pixels.
- On failure the output is `{"status": "error", "error": "...", "output": null}`.

## The shortcut: undo window

`paste-safe` is a small state machine (`redactor/pastesafe.py`). The
Hammerspoon binding (`macos/screenshot_redactor.lua`) runs it on each
**⌃⌥⌘V** press and shows the result as a notification.

| Clipboard state when you press ⌃⌥⌘V | Result |
|---|---|
| Image with secrets | The clipboard is replaced by the redacted PNG. The original is stashed (dir 0700, file 0600) for the undo window. |
| Image, nothing found | The clipboard is untouched. Notification: "Screenshot clean". |
| No image | Nothing happens. Notification: "No image on clipboard". |
| **Second press within the undo window**, and the clipboard still holds what the redactor put there | **The original screenshot is restored.** |

- The undo window is **60 s**. Set it with `VCC_UNDO_WINDOW`; `M.undoWindow`
  in the Lua file must match.
- Undo only fires if the pasteboard `changeCount` is still the one the
  redactor produced. If you copied something else in between, the next press
  is treated as a new redaction.
- After the window, Hammerspoon runs `python3 -m redactor cleanup`, which
  deletes the stashed original. Any later press also deletes an expired
  stash.
- Stash location: `~/Library/Caches/screenshot-redactor/` on macOS. On Linux
  it is `$XDG_RUNTIME_DIR/screenshot-redactor-$UID/`. Override with
  `VCC_STATE_DIR`.

## Fail-closed behaviour

An unchecked screenshot is never handed to ⌘V.

- **CLI:** if OCR fails, the CLI exits with code `2` and writes no output
  file. This covers a missing tesseract or Vision helper, a non-zero exit, a
  timeout (`VCC_OCR_TIMEOUT`, default 20 s) and garbage output. It also
  covers "blind OCR": zero words returned for an image that clearly contains
  detail (`VCC_BLIND_EDGE`).
- **Shortcut:** any exception during redaction replaces the clipboard image
  with a warning *text*:
  `[screenshot-redactor] OCR failed — the screenshot was NOT pasted …`.
  The original is stashed, and a second press within the undo window
  restores it deliberately.
- **Python itself fails** (crash, no JSON, can't start, killed after
  `M.timeout` = 20 s): the Lua binding fails closed on its own. It swaps the
  clipboard image for a warning text and keeps the original in memory, so a
  second press restores it.

## No network

- `redactor/` imports no networking module. `tests/test_no_network.py`
  enforces this with an AST check.
- The only subprocesses are `tesseract` and `macos/vcc-helper`.
- The Swift helper uses only AppKit, Foundation and Vision, with no
  URLSession, sockets or `import Network`. This is also checked by a test.
- A test runs the CLI with Python's socket connect and resolve functions
  replaced by ones that raise.
- A further test runs the CLI inside an empty network namespace
  (`unshare -rn`). It is skipped where unprivileged user namespaces are
  unavailable.

## Reproducing the results

All commands are run from the repo root on Linux with tesseract installed.

```sh
python3 -m pytest -q                       # unit/integration tests
python3 tools/eval_corpus.py               # corpus: coverage, re-OCR leak check, per-image latency
python3 tools/eval_corpus.py --out /tmp/eval --json /tmp/eval.json   # keep outputs + JSON
python3 bench/entropy_stress.py            # entropy detector catch / false-positive / speed (exits non-zero on miss)
python3 tools/gen_corpus.py --out corpus   # regenerate the synthetic corpus (deterministic)
```

Latency of one image through the CLI (the `timings` field, plus process
wall time):

```sh
python3 -m redactor corpus/images/23_fullscreen_terminal.png -o /tmp/o.png --compact
```

### Measured on the build box

These numbers come from Linux, Python 3.14, tesseract 5.5.0 with the
`tessdata_fast` English model, and **2 effective vCPUs** (cgroup quota).

- `pytest`: 234 passed, 1 skipped (the network-namespace test; unprivileged
  user namespaces are unavailable in the container).
- Corpus: 26/26 images pass. 121/121 planted secrets are fully covered
  (API keys 20, assignments 14, cards 4, emails 18, high-entropy 6, internal
  hosts 25, phones 26, private-key lines 8). Re-OCR of the outputs finds 0
  leaks. Both clean images come back `clean` and pixel-identical.
- Entropy stress: `RESULT: PASS`.
  - Random tokens of length 20–80: ≥ 0.99 caught for base64, base62 and hex;
    ≥ 0.97 for base32, base36 and base58.
  - Prose false positives: 0 / 17,340 distinct words.
  - About 3–18 ms per 60-line screen.
- Latency, tesseract backend:

  | Image | Time |
  |---|---|
  | Typical window-sized screenshot | median ≈ 320 ms |
  | 2880×1800 full-screen dashboard | ≈ 550 ms |
  | **2880×1800 full-screen dense terminal** | **≈ 1.5–1.7 s** (≈ 1.4 s of it OCR) |

**The < 1 s full-screen target is not met on this box with tesseract.**
Running tesseract on the whole dense terminal costs ≈ 2.9 s of CPU time.
Even split into parallel bands across 2 vCPUs, that leaves OCR at about
1.4 s, and the model in use is already the fast variant.

Things tried that did not reach 1 s without degrading results:

- Downscaling for OCR (`VCC_TARGET_LINE_PX` 12–20): best ≈ 1.1 s, but
  detection became unstable. For example, the internal-host hit dropped out
  at 16–18 px.
- Different band counts (`VCC_BANDS_PER_CPU` 1, 4).
- Other page-segmentation modes.

On a Mac the shortcut uses Apple Vision through `macos/vcc-helper`, and that
path is expected to be well under 1 s. **That has not been measured.** The
Vision path, the Swift helper, the pasteboard round-trips and the Hammerspoon
hotkey are all unverified on macOS: they were written and unit-tested against
fakes on Linux only.
