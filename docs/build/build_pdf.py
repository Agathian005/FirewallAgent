"""Turns the Markdown documents into one PDF: pandoc makes HTML, Chrome draws and prints it."""

import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
DOCS = HERE.parent
OUT = HERE / "out"
SOURCES = [DOCS / "00-plan.md", DOCS / "phase-1.md"]
TARGET = DOCS / "FirewallAgent_Plan_and_Phase_1_Lesson.pdf"
MERMAID_VERSION = "11"

# ruff: noqa: E501
HEAD = """<style>
@page { size: A4; margin: 18mm 17mm 20mm;
  @bottom-center { content: counter(page) " / " counter(pages); font: 9pt Inter, sans-serif; color: #666; } }
body { font: 10.5pt/1.5 Inter, "Segoe UI", Arial, sans-serif; color: #1b1f24; max-width: none; margin: 0; padding: 0; }
h1 { font-size: 23pt; line-height: 1.2; break-before: page; margin: 0 0 12pt; }
header h1 { break-before: auto; margin-top: 60mm; font-size: 30pt; }
h2 { font-size: 15pt; margin: 20pt 0 6pt; } h3 { font-size: 12pt; margin: 14pt 0 4pt; }
h2, h3 { break-after: avoid; }
#TOC { break-before: page; } #TOC ul { list-style: none; padding-left: 14pt; } #TOC > ul { padding: 0; }
a { color: #0b57a4; text-decoration: none; } p, li { orphans: 3; widows: 3; }
table { border-collapse: collapse; width: calc(100% - 2px); display: table; overflow: visible; font-size: 9pt; margin: 8pt 0; }
th, td { border: 1px solid #c9d0d8; padding: 4pt 6pt; text-align: left; vertical-align: top; }
th { background: #eef2f6; } tr { break-inside: avoid; } thead { display: table-header-group; }
code { font: 9pt "DejaVu Sans Mono", Consolas, monospace; overflow-wrap: anywhere; }
pre { background: #f5f7f9; border: 1px solid #dde3e9; border-radius: 4px; padding: 7pt; break-inside: avoid; white-space: pre-wrap; }
pre code { font-size: 8.3pt; }
pre.mermaid { background: none; border: 0; padding: 0; text-align: center; white-space: pre; }
pre.mermaid svg { max-width: 100% !important; max-height: 225mm; height: auto; }
</style>"""

SCRIPT = """<script src="node_modules/mermaid/dist/mermaid.min.js"></script><script>
document.querySelectorAll("pre.mermaid").forEach(e => { e.textContent = e.textContent; });
mermaid.initialize({ startOnLoad: false, theme: "neutral", fontFamily: "Inter, Arial, sans-serif" });
document.fonts.ready.then(() => mermaid.run()).catch(e => { document.title = "DIAGRAM ERROR " + e; });
</script>"""


def run(*command: str | Path) -> None:
    subprocess.run([str(part) for part in command], check=True, cwd=OUT)  # noqa: S603


def main() -> None:
    OUT.mkdir(exist_ok=True)
    if not (OUT / "node_modules/mermaid").exists():
        run(
            "npm", "install", "--silent", "--no-save", "--prefix", OUT, f"mermaid@{MERMAID_VERSION}"
        )
    (OUT / "head.html").write_text(HEAD)
    (OUT / "script.html").write_text(SCRIPT)
    page = OUT / "document.html"
    run(
        "pandoc", *SOURCES, "-f", "gfm", "-t", "html5", "-s", "--toc", "--toc-depth=2",
        "-H", "head.html", "-A", "script.html", "-V", "document-css=false",
        "-M", "title=FirewallAgent: plan and Phase 1 lesson", "-M", "lang=en", "-o", page,
    )  # fmt: skip
    chrome = next(
        filter(None, map(shutil.which, ["google-chrome", "chromium", "chrome", "msedge"]))
    )
    run(
        chrome, "--headless", "--no-sandbox", "--allow-file-access-from-files",
        "--virtual-time-budget=20000", "--no-pdf-header-footer",
        "--generate-pdf-document-outline", f"--print-to-pdf={TARGET}", page.as_uri(),
    )  # fmt: skip
    print(TARGET)


if __name__ == "__main__":
    main()
