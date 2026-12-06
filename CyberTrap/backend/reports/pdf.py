"""
Minimal text PDF writer (no third-party dependency).

Produces a valid PDF 1.4 file with the built-in Helvetica fonts: headings,
paragraphs (wrapped), simple two-column tables and page numbers. It is used
for CyberTrap report exports; content is always plain text taken from the
database, so no HTML or script is ever embedded.

Usage:
    doc = PdfDocument("CyberTrap report")
    doc.heading("Summary")
    doc.paragraph("Text ...")
    doc.table([("Total events", "42")])
    data = doc.render()        # bytes
"""

import textwrap
import zlib
from datetime import datetime, timezone

PAGE_W, PAGE_H = 595, 842  # A4 in points
MARGIN = 50
FONT_SIZES = {"title": 18, "heading": 13, "body": 10, "small": 8}
LINE = {"title": 24, "heading": 19, "body": 14, "small": 11}


def _safe(text):
    """Latin-1 text with PDF string escapes; other characters become '?'."""
    text = str(text if text is not None else "")
    text = text.replace("\u2192", "->").replace("\u2014", "-").replace("\u2013", "-").replace("\u2026", "...")
    text = text.encode("latin-1", "replace").decode("latin-1")
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").replace("\r", " ").replace("\n", " ")


class PdfDocument:
    def __init__(self, title, subtitle=None):
        self.title = title
        self.pages = []
        self.ops = []
        self.y = PAGE_H - MARGIN
        self._new_page()
        self._text(title, "title", bold=True)
        if subtitle:
            self._text(subtitle, "small")
        self.y -= 6

    # ------------------------------------------------------------ layout
    def _new_page(self):
        if self.ops:
            self.pages.append(self.ops)
        self.ops = []
        self.y = PAGE_H - MARGIN

    def _ensure(self, height):
        if self.y - height < MARGIN + 20:
            self._new_page()

    def _text(self, text, style="body", bold=False, x=MARGIN):
        size = FONT_SIZES[style]
        self._ensure(LINE[style])
        font = "F2" if bold else "F1"
        self.ops.append(f"BT /{font} {size} Tf {x} {self.y - size} Td ({_safe(text)}) Tj ET")
        self.y -= LINE[style]

    def heading(self, text):
        self.y -= 6
        self._ensure(LINE["heading"] + LINE["body"] * 2)
        self._text(text, "heading", bold=True)
        self.ops.append(f"0.75 0.8 0.86 RG 0.6 w {MARGIN} {self.y + 4} m {PAGE_W - MARGIN} {self.y + 4} l S")
        self.y -= 4

    def paragraph(self, text, style="body", width=None):
        width = width or (95 if style == "body" else 120)
        for line in textwrap.wrap(str(text or ""), width) or [""]:
            self._text(line, style)

    def bullets(self, items, limit=200):
        for item in list(items)[:limit]:
            lines = textwrap.wrap(str(item), 90) or [""]
            self._text("- " + lines[0])
            for rest in lines[1:]:
                self._text("  " + rest, x=MARGIN + 8)

    def table(self, rows, col=200, header=None):
        """rows: iterable of tuples (2+ columns). Columns after the first share the width."""
        rows = [tuple("" if c is None else c for c in r) for r in rows]
        if header:
            rows = [tuple(header)] + rows
        if not rows:
            self.paragraph("No records.")
            return
        cols = max(len(r) for r in rows)
        rest = (PAGE_W - 2 * MARGIN - col) / max(cols - 1, 1)
        chars_first = int(col / 5.2)
        chars_rest = max(int(rest / 5.2), 6)
        for index, row in enumerate(rows):
            self._ensure(LINE["body"])
            bold = header is not None and index == 0
            x = MARGIN
            for c, cell in enumerate(row):
                limit = chars_first if c == 0 else chars_rest
                text = str(cell)
                if len(text) > limit:
                    text = text[: limit - 3] + "..."
                font = "F2" if bold else "F1"
                self.ops.append(f"BT /{font} {FONT_SIZES['body']} Tf {x:.1f} {self.y - FONT_SIZES['body']} Td ({_safe(text)}) Tj ET")
                x += col if c == 0 else rest
            self.y -= LINE["body"]

    def spacer(self, height=8):
        self.y -= height

    # ------------------------------------------------------------ output
    def render(self):
        pages = self.pages + ([self.ops] if self.ops else [])
        total = len(pages)
        objects = []  # index 0 -> object 1

        def add(body):
            objects.append(body)
            return len(objects)

        catalog = add(None)
        pages_id = add(None)
        font1 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        font2 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        kids = []
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        for number, ops in enumerate(pages, 1):
            footer = (f"BT /F1 8 Tf {MARGIN} 30 Td ({_safe(self.title)} - generated {stamp}) Tj ET "
                      f"BT /F1 8 Tf {PAGE_W - MARGIN - 50} 30 Td (Page {number} of {total}) Tj ET")
            stream = zlib.compress(("\n".join(ops + [footer])).encode("latin-1"))
            content = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream")
            page = add(
                f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                f"/Resources << /Font << /F1 {font1} 0 R /F2 {font2} 0 R >> >> /Contents {content} 0 R >>".encode()
            )
            kids.append(page)
        objects[catalog - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode()
        objects[pages_id - 1] = f"<< /Type /Pages /Kids [{' '.join(f'{k} 0 R' for k in kids)}] /Count {total} >>".encode()

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for number, body in enumerate(objects, 1):
            offsets.append(len(out))
            out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
        for offset in offsets:
            out += f"{offset:010d} 00000 n \n".encode()
        out += f"trailer\n<< /Size {len(objects) + 1} /Root {catalog} 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
        return bytes(out)
