#!/bin/sh
# Install screenshot-redactor on macOS:
#   1. private venv with Pillow (the only Python dependency)
#   2. compile the Swift helper (Apple Vision OCR + pasteboard access)
#   3. install the Hammerspoon binding (⌃⌥⌘V) and self-test on the corpus
# Requirements: Xcode Command Line Tools (xcode-select --install), Hammerspoon.
set -eu
REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"

echo "==> Python venv"
if [ ! -x .venv/bin/python3 ]; then
  /usr/bin/env python3 -m venv .venv
fi
.venv/bin/python3 -c 'import PIL' 2>/dev/null || .venv/bin/python3 -m pip install --quiet 'Pillow>=9'
PY="$REPO/.venv/bin/python3"

echo "==> Building Swift helper (Vision OCR)"
xcrun swiftc -O -o macos/vcc-helper macos/vcc-helper.swift

echo "==> Self-test: redact a corpus image with Apple Vision"
"$PY" -m redactor --backend vision corpus/images/01_terminal_openai_key.png -o /tmp/vcc-selftest.png --compact
rm -f /tmp/vcc-selftest.png

echo "==> Installing Hammerspoon binding"
mkdir -p "$HOME/.hammerspoon"
sed -e "s|@REPO@|$REPO|g" -e "s|@PYTHON@|$PY|g" macos/screenshot_redactor.lua > "$HOME/.hammerspoon/screenshot_redactor.lua"
touch "$HOME/.hammerspoon/init.lua"
grep -q 'require("screenshot_redactor")' "$HOME/.hammerspoon/init.lua" || \
  printf '\nrequire("screenshot_redactor")\n' >> "$HOME/.hammerspoon/init.lua"

cat <<EOF

Done.  Now:
  1. Hammerspoon menu-bar icon → "Reload Config" (start Hammerspoon first if needed).
  2. Allow Hammerspoon notifications (System Settings → Notifications → Hammerspoon).
  3. ⌃⇧⌘4 to screenshot to the clipboard, then ⌃⌥⌘V, then ⌘V to paste.
EOF
