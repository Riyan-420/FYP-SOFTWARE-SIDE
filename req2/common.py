"""Shared helpers for the Req2 tools: paths, own IP, keep-awake. Standard library only."""
import ctypes
import os
import socket
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def data_dir(arg=None):
    """--data-dir, else the REQ2_DATA setting, else data/req2 inside the repo (git-ignored)."""
    d = Path(arg or os.environ.get("REQ2_DATA") or REPO / "data" / "req2")
    d.mkdir(parents=True, exist_ok=True)
    return d


def own_ip(probe="192.168.1.1"):
    """This machine's LAN address (no packet is sent: UDP connect only picks a route)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((probe, 9))
        return s.getsockname()[0]
    finally:
        s.close()


class KeepAwake:
    """Stop the machine sleeping during a session: caffeinate on macOS, SetThreadExecutionState on Windows."""
    def __enter__(self):
        self.proc = None
        if sys.platform == "darwin":
            self.proc = subprocess.Popen(["caffeinate", "-dimsu", "-w", str(os.getpid())])
        elif os.name == "nt":
            ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001)  # CONTINUOUS | SYSTEM_REQUIRED
        return self

    def __exit__(self, *exc):
        if self.proc:
            self.proc.terminate()
        elif os.name == "nt":
            ctypes.windll.kernel32.SetThreadExecutionState(0x80000000)
