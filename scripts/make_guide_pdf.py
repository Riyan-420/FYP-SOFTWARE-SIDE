"""Render docs/HOW_IT_WORKS.md to docs/HOW_IT_WORKS.pdf (A4) with headless Microsoft Edge.

Run (repo root):  .venv\\Scripts\\python scripts\\make_guide_pdf.py
Needs: pip install markdown (already in the laptop venv after setup) and Microsoft Edge.
"""
import os
import subprocess
import time

import markdown

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "docs", "HOW_IT_WORKS.md")
HTML = os.path.join(ROOT, "data", "HOW_IT_WORKS.html")          # build file, git-ignored
PDF = os.path.join(ROOT, "docs", "HOW_IT_WORKS.pdf")
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

CSS = """
@page { size: A4; margin: 16mm 15mm 16mm 15mm; }
body { font: 10.2pt/1.5 "Segoe UI", Arial, sans-serif; color: #1b2430; }
h1 { font-size: 22pt; margin: 0 0 4pt; color: #0b3d3a; border-bottom: 3px solid #12a594; padding-bottom: 6pt; }
h2 { font-size: 14.5pt; color: #0b3d3a; margin: 18pt 0 6pt; border-bottom: 1px solid #cfdcdc; padding-bottom: 3pt;
     page-break-after: avoid; }
h3 { font-size: 11.5pt; color: #8a3b12; margin: 12pt 0 4pt; page-break-after: avoid; }
p, li { margin: 3pt 0; }
code { font-family: Consolas, "Cascadia Mono", monospace; font-size: 8.8pt; background: #eef3f3; padding: 0 3px; border-radius: 3px; }
pre { background: #0f1720; color: #d8e6e6; padding: 8pt 10pt; border-radius: 5px; font-size: 7.9pt; line-height: 1.4;
      white-space: pre-wrap; overflow-wrap: anywhere; page-break-inside: avoid; }
pre code { background: none; color: inherit; padding: 0; font-size: inherit; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0 8pt; font-size: 8.9pt; page-break-inside: auto; }
th { background: #0b3d3a; color: #fff; text-align: left; padding: 4pt 6pt; }
td { border-bottom: 1px solid #dde6e6; padding: 3.5pt 6pt; vertical-align: top; }
tr { page-break-inside: avoid; }
tr:nth-child(even) td { background: #f5f9f9; }
hr { border: none; border-top: 1px solid #cfdcdc; margin: 10pt 0; }
em { color: #4a5866; }
strong { color: #0b2e2c; }
a { color: #0e7c70; text-decoration: none; }
"""


def main():
    with open(SRC, encoding="utf-8") as f:
        body = markdown.markdown(f.read(), extensions=["tables", "fenced_code"])
    os.makedirs(os.path.dirname(HTML), exist_ok=True)
    with open(HTML, "w", encoding="utf-8") as f:
        f.write(f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Mehfooz Cargo - how everything works</title>"
                f"<style>{CSS}</style></head><body>{body}</body></html>")
    profile = os.path.join(os.environ.get("TEMP", ROOT), "guide_edge_profile")
    url = "file:///" + HTML.replace("\\", "/").replace(" ", "%20")
    if os.path.exists(PDF):
        os.remove(PDF)
    for _ in range(3):
        subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", f"--user-data-dir={profile}",
                        f"--print-to-pdf={PDF}", url], check=True, capture_output=True, timeout=120)
        for _ in range(60):
            if os.path.exists(PDF) and os.path.getsize(PDF) > 0:
                break
            time.sleep(0.5)
        if os.path.exists(PDF):
            break
    assert os.path.exists(PDF), "PDF was not written"
    print("wrote", PDF, os.path.getsize(PDF), "bytes")


if __name__ == "__main__":
    main()
