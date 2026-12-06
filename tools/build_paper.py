"""Build the white paper: put the repository's real code into the template, then print it to PDF.

    python tools/build_paper.py            # writes docs/whitepaper/post-quantum-security.html and .pdf

The template (docs/whitepaper/paper.template.html) holds markers like <!--CODE:labs/lab03_toy_lwe.py-->;
each is replaced by that file, syntax-coloured, so the paper always shows the code that the tests run.
The PDF step needs Google Chrome or Chromium (and a network connection for the KaTeX math fonts).
"""
import html
import io
import keyword
import os
import re
import shutil
import subprocess
import sys
import tokenize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs", "whitepaper")
CHROME = ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", shutil.which("google-chrome") or "",
          shutil.which("chromium") or "", shutil.which("chromium-browser") or "")


def colour(source):
    """Python source -> HTML with spans for comments, strings, keywords, numbers and definitions."""
    lines = source.splitlines(keepends=True)
    starts = [0]
    for ln in lines:
        starts.append(starts[-1] + len(ln))
    out, pos, prev = [], 0, None
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        a = starts[tok.start[0] - 1] + tok.start[1]
        b = starts[tok.end[0] - 1] + tok.end[1]
        if a > pos:
            out.append(html.escape(source[pos:a]))
        text = html.escape(source[a:b])
        cls = None
        if tok.type == tokenize.COMMENT:
            cls = "c"
        elif tok.type == tokenize.STRING:
            cls = "c" if prev in (None, tokenize.NEWLINE, tokenize.INDENT, tokenize.NL, tokenize.DEDENT) else "s"
        elif tok.type == tokenize.NUMBER:
            cls = "n"
        elif tok.type == tokenize.NAME and keyword.iskeyword(tok.string):
            cls = "k"
        elif tok.type == tokenize.NAME and prev == "def":
            cls = "f"
        out.append('<span class="%s">%s</span>' % (cls, text) if cls and text else text)
        pos = max(pos, b)
        prev = "def" if tok.string in ("def", "class") else tok.type
    out.append(html.escape(source[pos:]))
    return "".join(out)


def build():
    with open(os.path.join(DOCS, "paper.template.html"), encoding="utf-8") as fh:
        page = fh.read()

    def listing(m):
        rel = m.group(1)
        with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
            return '<pre class="py"><span class="file">%s</span>%s</pre>' % (html.escape(rel), colour(fh.read().rstrip("\n")))
    page, n = re.subn(r"<!--CODE:([\w./-]+)-->", listing, page)
    out = os.path.join(DOCS, "post-quantum-security.html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(page)
    print("wrote %s (%d code listings)" % (os.path.relpath(out, ROOT), n))
    chrome = next((c for c in CHROME if c and os.path.exists(c)), None)
    if not chrome:
        print("no Chrome found: open the HTML in a browser and print it to PDF")
        return 0
    pdf = os.path.join(DOCS, "post-quantum-security.pdf")
    subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", "--virtual-time-budget=40000",
                    "--run-all-compositor-stages-before-draw", "--print-to-pdf=" + pdf, "file://" + out],
                   capture_output=True, timeout=300)
    print("wrote %s" % os.path.relpath(pdf, ROOT) if os.path.exists(pdf) else "the PDF was not written")
    return 0


if __name__ == "__main__":
    sys.exit(build())
