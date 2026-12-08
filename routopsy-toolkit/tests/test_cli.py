"""`routopsy --help` runs and exits 0.

Guards the regression where the Docker client was created at import time, so
every invocation (even --help) needed a running daemon.
"""
import os
import subprocess
import sys
from pathlib import Path

TOOLKIT = Path(__file__).resolve().parent.parent
SRC = TOOLKIT / "src"


def test_help_exits_zero():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "routopsy.main", "--help"],
        cwd=TOOLKIT,
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    assert "--interface" in result.stdout
