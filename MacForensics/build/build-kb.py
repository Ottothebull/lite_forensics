#!/usr/bin/env python3
"""Render a KB markdown file to self-contained HTML and (optionally) PDF via Chrome."""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

import markdown

CSS = """:root{--b:#0b3d91;--a:#00a3e0}
body{font-family:-apple-system,'Segoe UI',Arial,Helvetica,sans-serif;max-width:1000px;margin:0 auto;padding:32px 40px;color:#1f2933;line-height:1.55;font-size:14px}
h1{color:#fff;background:linear-gradient(90deg,var(--b),var(--a));padding:18px 22px;border-radius:8px;font-size:24px;margin-top:0;line-height:1.3}
h2{color:var(--b);border-bottom:2px solid var(--a);padding-bottom:4px;margin-top:32px;page-break-after:avoid;break-after:avoid}
h3{color:#173f73;margin-top:20px;page-break-after:avoid;break-after:avoid}
h4{color:#173f73;margin-top:16px;page-break-after:avoid}
table{border-collapse:collapse;width:100%;margin:10px 0;font-size:12px;page-break-inside:auto}
th{background:var(--b);color:#fff;text-align:left}
th,td{border:1px solid #d5dbe3;padding:5px 8px;vertical-align:top;overflow-wrap:anywhere;word-break:break-word}
tr:nth-child(even) td{background:#f5f8fc}
tr{page-break-inside:avoid;break-inside:avoid}
code{font-family:Menlo,Consolas,'Courier New',monospace;background:#eef2f7;padding:1px 4px;border-radius:3px;font-size:11.5px;overflow-wrap:anywhere}
pre{background:#0f1b2d;color:#e6edf3;padding:12px 14px;border-radius:6px;overflow-x:auto;
    white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere;
    page-break-inside:auto;break-inside:auto;font-size:11.5px;line-height:1.45}
pre code{background:none;color:inherit;padding:0;font-size:inherit;white-space:inherit}
td:first-child code{white-space:normal}
blockquote{border-left:5px solid #e67e22;background:#fff6e9;margin:12px 0;padding:8px 14px;page-break-inside:avoid}
a{color:var(--b)}hr{border:none;border-top:1px solid #d5dbe3;margin:26px 0}
.footer{margin-top:40px;color:#7b8794;font-size:11px;border-top:1px solid #d5dbe3;padding-top:8px}
@media print{
  body{max-width:none;padding:0;font-size:11.5px}
  h1{font-size:20px;padding:14px 16px}
  h2{font-size:16px;margin-top:22px}
  h3{font-size:13.5px}
  pre{font-size:9.5px;padding:8px 10px}
  table{font-size:9.5px}
  code{font-size:9.5px}
  a{text-decoration:none;color:inherit}
}
@page{size:A4;margin:14mm 12mm}
"""


def render_html(md_path: Path, html_path: Path, title: str, footer: str) -> str:
    md = md_path.read_text(encoding="utf-8")
    body = markdown.markdown(
        md,
        extensions=["tables", "fenced_code", "sane_lists", "toc"],
        extension_configs={"toc": {"permalink": False}},
    )
    # Defend against a markdown-table pipe escape becoming a visible backslash
    # in front of Unblock-File (historic hand-fix).
    body = body.replace(r"\| Unblock-File", "| Unblock-File")
    body = body.replace(r"\ Unblock-File", " Unblock-File")
    body = re.sub(
        r"Get-ChildItem -Recurse\\(\s*)\|(\s*)Unblock-File",
        r"Get-ChildItem -Recurse\1|\2Unblock-File",
        body,
    )
    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>
{CSS}
</style></head><body>
{body}
<div class="footer">{footer}</div></body></html>"""
    html_path.write_text(html, encoding="utf-8")
    return html


def print_pdf(html_path: Path, pdf_path: Path) -> None:
    html_url = html_path.resolve().as_uri()
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "google-chrome",
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_path.resolve()}",
        html_url,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r.returncode != 0 or not pdf_path.exists():
        raise SystemExit(
            f"Chrome PDF failed ({r.returncode}):\n{r.stdout}\n{r.stderr}"
        )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--md", required=True)
    ap.add_argument("--html", required=True)
    ap.add_argument("--pdf", help="optional PDF output path")
    ap.add_argument("--title", required=True)
    ap.add_argument("--footer", required=True)
    args = ap.parse_args()
    md = Path(args.md)
    html = Path(args.html)
    render_html(md, html, args.title, args.footer)
    print("wrote", html)
    # Safety check
    text = html.read_text(encoding="utf-8")
    if re.search(r"Recurse\\s*\\|\\s*Unblock-File|Recurse\\\\\|\\s*Unblock", text):
        raise SystemExit("ERROR: stray backslash still present next to Unblock-File")
    if "Unblock-File" in text and re.search(r"\\+\s*Unblock-File", text):
        raise SystemExit("ERROR: backslash before Unblock-File in HTML")
    if args.pdf:
        print_pdf(html, Path(args.pdf))
        print("wrote", args.pdf)


if __name__ == "__main__":
    main()
