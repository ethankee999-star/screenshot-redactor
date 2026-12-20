"""No network: static check of imports + a run with sockets disabled
(and, where the kernel allows, inside a fresh network namespace)."""
import ast
import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NETWORK_MODULES = {"socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx", "aiohttp",
                   "ftplib", "smtplib", "telnetlib", "xmlrpc", "asyncio", "websocket", "websockets"}
IMG = os.path.join(ROOT, "corpus", "images", "07_editor_env_file.png")


def test_no_network_imports_in_redactor():
    bad = []
    for fn in os.listdir(os.path.join(ROOT, "redactor")):
        if not fn.endswith(".py"):
            continue
        tree = ast.parse(open(os.path.join(ROOT, "redactor", fn)).read())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            bad += ["%s: %s" % (fn, n) for n in names if n.split(".")[0] in NETWORK_MODULES]
    assert bad == []


def test_swift_helper_uses_no_network_apis():
    src = open(os.path.join(ROOT, "macos", "vcc-helper.swift")).read()
    for api in ("URLSession", "NSURLConnection", "Network", "CFSocket", "NWConnection", "http://", "https://"):
        if api == "Network":
            assert "import Network" not in src
        else:
            assert api not in src, api


GUARD = r"""
import socket, sys
def _blocked(*a, **k):
    raise RuntimeError("NETWORK ACCESS ATTEMPTED")
socket.socket.connect = _blocked
socket.socket.connect_ex = _blocked
socket.create_connection = _blocked
socket.getaddrinfo = _blocked
sys.argv = ["redactor"] + sys.argv[1:]
from redactor.__main__ import main
sys.exit(main())
"""


def test_runs_with_sockets_blocked(tmp_path):
    p = subprocess.run([sys.executable, "-c", GUARD, IMG, "-o", str(tmp_path / "o.png"), "--backend", "tesseract"],
                       cwd=ROOT, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert "NETWORK ACCESS ATTEMPTED" not in p.stderr


def _netns_works():
    if not shutil.which("unshare"):
        return False
    return subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _netns_works(), reason="unprivileged network namespaces unavailable")
def test_runs_in_network_namespace(tmp_path):
    """`unshare -rn` = new network namespace with no interfaces up: networking off."""
    out = tmp_path / "o.png"
    p = subprocess.run(["unshare", "-rn", sys.executable, "-m", "redactor", IMG, "-o", str(out), "--backend",
                        "tesseract", "--compact"], cwd=ROOT, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert '"status": "redacted"' in p.stdout and out.exists()
    # sanity: the namespace really has no network
    q = subprocess.run(["unshare", "-rn", sys.executable, "-c",
                        "import socket; socket.create_connection(('1.1.1.1', 53), timeout=2)"],
                       capture_output=True, text=True)
    assert q.returncode != 0
