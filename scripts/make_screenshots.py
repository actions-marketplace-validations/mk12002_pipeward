"""Regenerate the screenshots in docs/images/screenshots/ from real output.

    python scripts/make_screenshots.py            # needs Chrome, Chromium or Edge
    PIPEWARD_BROWSER=/path/to/chrome python scripts/make_screenshots.py

Nothing in the images is mocked up. The script:

1. assembles a demo repository from the inert test fixtures (GitHub Actions
   with a reusable-workflow and artifact chain, GitLab CI, Jenkins, Azure
   Pipelines), so every payload is a harmless echo;
2. runs the real `pipeward` CLI on it (scan, fix, explain, annotations) and
   captures stdout byte for byte;
3. renders terminal output into a terminal-styled page, and screenshots the
   real HTML report and the real Markdown report with a headless browser.

The HTML-report images are excerpts of the generated report.html: sections
are trimmed, never edited. Needs Pillow for cropping (pip install pillow) and
Python-Markdown for the Markdown preview (pip install markdown).
"""

from __future__ import annotations

import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
OUT = ROOT / "docs" / "images" / "screenshots"
SCALE = 2  # device pixel ratio: crisp on high-DPI screens

BROWSER_CANDIDATES = [
    os.environ.get("PIPEWARD_BROWSER", ""),
    shutil.which("google-chrome") or "",
    shutil.which("chromium") or "",
    shutil.which("chromium-browser") or "",
    shutil.which("chrome") or "",
    shutil.which("msedge") or "",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]


def find_browser() -> str:
    for candidate in BROWSER_CANDIDATES:
        if candidate and Path(candidate).exists():
            return candidate
    sys.exit("no Chrome/Chromium/Edge found: set PIPEWARD_BROWSER")


# -- the demo repository ----------------------------------------------------------------


def build_demo_repo(dest: Path) -> Path:
    """acme-app: one repository using four CI systems, built from inert fixtures."""
    shutil.copytree(FIXTURES / "chain" / ".github", dest / ".github")
    shutil.copy(FIXTURES / "gitlab" / ".gitlab-ci.yml", dest / ".gitlab-ci.yml")
    shutil.copy(FIXTURES / "jenkins" / "Jenkinsfile", dest / "Jenkinsfile")
    shutil.copy(FIXTURES / "azure" / "azure-pipelines.yml", dest / "azure-pipelines.yml")
    shutil.copy(
        ROOT / "examples" / "vulnerable-repo" / ".github" / "workflows" / "pwn-request.yml",
        dest / ".github" / "workflows" / "pr-triage.yml",
    )
    return dest


_DEMO_PATHS: list[str] = []


def anonymize(text: str) -> str:
    """Replace this machine's path to the demo repo (every spelling) with 'acme-app'."""
    for path in sorted(_DEMO_PATHS, key=len, reverse=True):
        text = text.replace(path, "acme-app")
    return text


def run_cli(*args: str, cwd: Path) -> str:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "COLUMNS": "100"}
    proc = subprocess.run(
        [sys.executable, "-m", "pipeward", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=120,
    )
    return proc.stdout


# -- terminal rendering ------------------------------------------------------------------

_TERMINAL_CSS = """
*{box-sizing:border-box}body{margin:0;background:transparent;font-family:ui-monospace,
'Cascadia Mono','SF Mono',Menlo,Consolas,monospace}
.win{margin:24px;border-radius:12px;background:#0d1117;box-shadow:0 12px 40px rgba(0,0,0,.35);
overflow:hidden;border:1px solid #30363d;width:WIDTHpx}
.bar{background:#161b22;padding:10px 14px;display:flex;align-items:center;gap:8px;
border-bottom:1px solid #30363d}
.dot{width:12px;height:12px;border-radius:50%}.r{background:#ff5f57}.y{background:#febc2e}
.g{background:#28c840}.title{color:#8b949e;font-size:12.5px;margin-left:10px;
font-family:-apple-system,'Segoe UI',sans-serif}
pre{margin:0;padding:18px 20px 20px;color:#c9d1d9;font-size:14px;line-height:1.55;
white-space:pre-wrap;word-break:break-word}
.p{color:#7ee787}.c{color:#e6edf3;font-weight:600}.dim{color:#8b949e}
.p0{color:#ff7b72;font-weight:700}.p1{color:#ffa657;font-weight:600}.p2{color:#e3b341}
.ok{color:#56d364}.add{color:#56d364;background:rgba(46,160,67,.15)}
.del{color:#ff7b72;background:rgba(248,81,73,.15)}.hunk{color:#79c0ff}
.hd{color:#d2a8ff;font-weight:600}
"""


def _highlight(line: str, mode: str) -> str:
    esc = html.escape(line)
    if mode == "diff":
        if line.startswith(("+++", "---")):
            return f'<span class="hd">{esc}</span>'
        if line.startswith("@@"):
            return f'<span class="hunk">{esc}</span>'
        if line.startswith("+"):
            return f'<span class="add">{esc}</span>'
        if line.startswith("-"):
            return f'<span class="del">{esc}</span>'
        return esc
    if line.startswith("wrote ") or line.startswith("  … "):
        return f'<span class="dim">{esc}</span>'
    if mode == "explain" and line and not line.startswith(" ") and line.endswith(":"):
        return f'<span class="hd">{esc}</span>'
    esc = re.sub(
        r"(P0:\d+|\[P0/CRITICAL\]|\[CRITICAL\]|grade F|::error)", r'<span class="p0">\1</span>', esc
    )
    esc = re.sub(r"(P1:\d+|\[P1/HIGH\]|\[HIGH\]|::warning)", r'<span class="p1">\1</span>', esc)
    esc = re.sub(r"(P2:\d+|::notice)", r'<span class="p2">\1</span>', esc)
    return esc


def terminal_page(title: str, blocks: list[tuple[str, str, str]], width: int = 980) -> str:
    """blocks: (command, captured output, highlight mode)."""
    body = []
    for command, output, mode in blocks:
        body.append(f'<span class="p">$</span> <span class="c">{html.escape(command)}</span>')
        body.extend(_highlight(line, mode) for line in output.rstrip("\n").splitlines())
        body.append("")
    css = _TERMINAL_CSS.replace("WIDTH", str(width))
    return (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><style>{css}</style></head><body>"
        f"<div class='win'><div class='bar'><span class='dot r'></span><span class='dot y'></span>"
        f"<span class='dot g'></span><span class='title'>{html.escape(title)}</span></div>"
        f"<pre>{chr(10).join(body).rstrip()}</pre></div></body></html>"
    )


# -- report excerpts ---------------------------------------------------------------------


def report_excerpt(
    report_html: str, keep: list[str], max_findings: int | None = None, max_rows: int | None = None
) -> str:
    """Keep the report head and only the named <h2> sections (by title prefix)."""
    head, _, rest = report_html.partition("<h2>")
    tail = "</div></body></html>"
    sections = ["<h2>" + s for s in rest.split("<h2>")] if rest else []
    sections[-1] = sections[-1].replace(tail, "")
    kept = []
    for section in sections:
        title = section[4:].split("<", 1)[0]
        if any(title.startswith(k) for k in keep):
            if max_findings is not None and title.startswith("Full findings"):
                # One balanced <div class="finding …"> card per finding.
                cards = section.split('<div class="finding ')
                section = '<div class="finding '.join(cards[: max_findings + 1])
            if max_rows is not None and "<tbody>" in section:
                before, _, body = section.partition("<tbody>")
                rows, _, after = body.partition("</tbody>")
                trs = rows.split("<tr")
                if len(trs) - 1 > max_rows:
                    more = len(trs) - 1 - max_rows
                    rows = "<tr".join(trs[: max_rows + 1]) + (
                        f'<tr><td colspan="9" style="color:var(--muted)">… {more} more rows '
                        "in the full report</td></tr>"
                    )
                section = before + "<tbody>" + rows + "</tbody>" + after
            kept.append(section)
    return head + "".join(kept) + tail


def header_only(report_html: str) -> str:
    head, _, _ = report_html.partition("<h2>")
    return head + "</div></body></html>"


# -- browser + cropping ------------------------------------------------------------------


def shoot(browser: str, page: Path, png: Path, width: int, height: int = 3200) -> None:
    raw = png.with_suffix(".raw.png")
    subprocess.run(
        [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--no-first-run",
            "--no-default-browser-check",
            "--default-background-color=00000000",
            f"--force-device-scale-factor={SCALE}",
            f"--window-size={width},{height}",
            f"--screenshot={raw}",
            page.as_uri(),
        ],
        check=True,
        capture_output=True,
        timeout=120,
    )
    trim(raw, png)
    raw.unlink()


def trim(src: Path, dest: Path, pad: int = 8) -> None:
    """Crop to the painted content (transparent or flat-background margins removed)."""
    from PIL import Image, ImageChops

    img = Image.open(src).convert("RGBA")
    bg = Image.new("RGBA", img.size, img.getpixel((img.width - 1, img.height - 1)))
    # Tolerant: anti-aliasing and compression noise must not count as content.
    diff = ImageChops.difference(img, bg).convert("L").point(lambda v: 255 if v > 24 else 0)
    box = diff.getbbox()
    if box:
        left, top, right, bottom = box
        p = pad * SCALE
        img = img.crop(
            (
                max(0, left - p),
                max(0, top - p),
                min(img.width, right + p),
                min(img.height, bottom + p),
            )
        )
    img.save(dest, optimize=True)


_MD_CSS = """
body{margin:0;background:#f6f8fa;font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif}
.card{margin:24px;background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:8px 28px 22px;
width:1040px;color:#1f2328;font-size:14.5px;line-height:1.55}
.cap{font-size:12px;color:#57606a;border-bottom:1px solid #d0d7de;padding:8px 0 10px;margin-bottom:6px}
h1{font-size:22px;border-bottom:1px solid #d0d7de;padding-bottom:6px}h2{font-size:18px;margin-top:22px}
table{border-collapse:collapse;margin:10px 0}th,td{border:1px solid #d0d7de;padding:5px 11px;font-size:13.5px}
th{background:#f6f8fa}code{background:rgba(175,184,193,.2);padding:1px 5px;border-radius:5px;font-size:12.5px}
"""


def markdown_page(md_text: str, max_lines: int = 34) -> str:
    import markdown

    excerpt = "\n".join(md_text.splitlines()[:max_lines])
    # GitHub nests list items indented by two spaces; Python-Markdown needs
    # four. Widen the indent so the preview nests the same way GitHub does.
    excerpt = re.sub(r"^((?:  )+)(?=[-*] )", lambda m: m.group(1) * 2, excerpt, flags=re.M)
    body = markdown.markdown(excerpt, extensions=["tables"])
    return (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><style>{_MD_CSS}</style></head><body>"
        "<div class='card'><div class='cap'>report.md: what the GitHub Action writes to the job "
        f"summary (rendered here with Python-Markdown)</div>{body}</div></body></html>"
    )


# -- main --------------------------------------------------------------------------------


def main() -> int:
    browser = find_browser()
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        repo = build_demo_repo(tmp / "acme-app")
        for variant in {repo, repo.resolve(), Path(os.path.realpath(repo))}:
            _DEMO_PATHS.extend([str(variant), variant.as_posix(), html.escape(variant.as_posix())])
        out = tmp / "report"

        scan_out = run_cli(
            "scan", ".", "--no-config", "--format", "all", "--out", str(out), cwd=repo
        )
        scan_out = scan_out.replace(str(out), "pipeward-report").replace("\\", "/")
        gate_out = run_cli(
            "scan",
            ".",
            "--no-config",
            "--format",
            "github",
            "--out",
            str(tmp / "gate"),
            "--fail-on",
            "P0",
            "--quiet",
            cwd=repo,
        )
        gate_lines = gate_out.splitlines()
        gate_out = "\n".join(
            [ln[:150] + ("…" if len(ln) > 150 else "") for ln in gate_lines[:6]]
            + ([f"  … {len(gate_lines) - 6} more annotations"] if len(gate_lines) > 6 else [])
        )
        fix_out = run_cli("fix", ".", cwd=repo)
        explain_out = run_cli("explain", "pwn-request", cwd=repo)

        pages = {
            "terminal-scan": terminal_page(
                "acme-app: pipeward scan (real output)",
                [
                    ("pipeward scan . --format all", scan_out, "scan"),
                    ("pipeward scan . --format github --fail-on P0 --quiet", gate_out, "scan"),
                ],
                width=1060,
            ),
            "terminal-fix": terminal_page(
                "acme-app: pipeward fix (real output, dry run)",
                [("pipeward fix .", "\n".join(fix_out.splitlines()[:40]), "diff")],
            ),
            "terminal-explain": terminal_page(
                "pipeward explain (real output)",
                [("pipeward explain pwn-request", explain_out, "explain")],
            ),
        }
        report_html = (out / "report.html").read_text(encoding="utf-8")
        report_html = anonymize(report_html)
        pages["report-overview"] = report_excerpt(report_html, ["Attack paths"])
        pages["report-findings"] = report_excerpt(
            report_html, ["Findings overview", "Per-file breakdown"], max_rows=8
        )
        pages["report-finding-detail"] = report_excerpt(
            report_html, ["Full findings"], max_findings=3
        )
        md = anonymize((out / "report.md").read_text(encoding="utf-8"))
        pages["markdown-summary"] = markdown_page(md)

        widths = {"report-overview": 1240, "report-findings": 1240, "report-finding-detail": 1240}
        for name, content in pages.items():
            page = tmp / f"{name}.html"
            content = anonymize(content)
            assert not any(p in content for p in _DEMO_PATHS), f"local path leaked into {name}"
            page.write_text(content, encoding="utf-8")
            width = widths.get(name, 1180)
            shoot(browser, page, OUT / f"{name}.png", width=width)
            print(f"wrote {(OUT / f'{name}.png').relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
