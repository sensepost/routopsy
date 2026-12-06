"""`main.py --help` runs and exits 0.

Guards the regression where the Docker client was created at import time, so
every invocation (even --help) needed a running daemon.
"""
import subprocess
import sys
from pathlib import Path

TOOLKIT = Path(__file__).resolve().parent.parent


def test_help_exits_zero():
    result = subprocess.run(
        [sys.executable, "main.py", "--help"],
        cwd=TOOLKIT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "--interface" in result.stdout
