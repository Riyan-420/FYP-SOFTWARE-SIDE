"""Req2 self-check for any laptop (Mac or Windows):  python -m req2.selfcheck [--model-dir DIR]

Prints Python and library versions, runs the parser checks, checks that ports 5683/udp, 8080 and 8081 are
free, and, with --model-dir, loads the model (version check included), times it on stored windows and
says whether packet capture is available. Ends with OK or the exact error.
"""
import argparse
import platform
import shutil
import socket
import sys
import time
from importlib.metadata import PackageNotFoundError, version

PKGS = ["numpy", "scipy", "scikit-learn", "lightgbm", "pandas", "aiocoap", "lakers-python", "aiohttp"]


def port_free(port, kind):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM)
    try:
        s.bind(("0.0.0.0" if kind == "udp" else "127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-dir")
    ap.add_argument("--windows", help="window table (.csv.gz) to time the model on")
    args = ap.parse_args()
    problems = []
    print(f"python   {platform.python_version()} on {platform.platform()}")
    if sys.version_info < (3, 11):
        problems.append("Python 3.11 or newer needed")
    for p in PKGS:
        try:
            print(f"{p:<14} {version(p)}")
        except PackageNotFoundError:
            problems.append(f"{p} not installed (pip install -r requirements-laptop.txt -r requirements-ml.txt)")
    from req2 import test_req2
    test_req2.test_annotator()
    test_req2.test_windows_and_labels()
    print("parsers  OK")
    for port, kind in ((5683, "udp"), (8080, "tcp"), (8081, "tcp")):
        print(f"port {port}/{kind:<3} {'free' if port_free(port, kind) else 'IN USE (stop the other hop/server first)'}")
    cap = shutil.which("tcpdump") or shutil.which("tshark")
    print(f"capture  {cap or 'off: scan features missing (plan D13, W3)'}")
    if args.model_dir:
        from req2.live import LiveDetector
        det = LiveDetector(args.model_dir, capture_file=args.windows or "none")
        print(f"model    {det.card['model']} window {det.w:g} s, trained {det.card['trained']}")
        if args.windows:
            import pandas as pd
            df = pd.read_csv(args.windows).head(500)
            t = time.perf_counter()
            (det.model or det.rules).predict(df.assign(session_id="x"))
            print(f"model    {(time.perf_counter() - t) / len(df) * 1000:.3f} ms per window ({len(df)} windows)")
    for p in problems:
        print("PROBLEM", p)
    print("selfcheck:", "FAILED" if problems else "OK")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
