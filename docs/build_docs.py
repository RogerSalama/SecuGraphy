"""Builds the Word and PDF versions of the report and the SRS from their Markdown sources.

Needs pandoc, LibreOffice (soffice) and python-docx. From the repo root:

    python docs/build_docs.py

Writes docs/out/SecuGraphy-Report.docx/.pdf and docs/out/SecuGraphy-SRS.docx/.pdf.
Edit report.md / SRS.md, not the generated files.
"""
import os
import shutil
import subprocess
import sys
import tempfile

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

DOCS = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(DOCS, "out")
FONT = "Calibri"
HEAD_FONT = "Calibri"
ACCENT = RGBColor(0x1F, 0x4E, 0x79)
INK = RGBColor(0x1F, 0x29, 0x33)
HEADER_FILL = "DCE6F1"
BORDER = "A6B4C4"


def run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True)


def make_reference(path: str) -> None:
    """Pandoc's default reference.docx with our fonts, sizes and margins."""
    run(["pandoc", "-o", path, "--print-default-data-file", "reference.docx"])
    doc = Document(path)
    # Look styles up by their stored name: python-docx's styles["Heading 1"] expects the
    # lower-case built-in name, which pandoc's reference file does not use.
    styles = {st.name: st for st in doc.styles}
    for name in ("Normal", "Body Text", "First Paragraph", "Compact", "Author", "Date"):
        if name in styles:
            st = styles[name]
            st.font.name = FONT
            st.font.size = Pt(11)
            st.font.color.rgb = INK
            st.paragraph_format.space_after = Pt(6)
            st.paragraph_format.line_spacing = 1.15
    sizes = {"Title": 26, "Subtitle": 14, "Heading 1": 16, "Heading 2": 13, "Heading 3": 11.5}
    for name, size in sizes.items():
        st = styles[name]
        st.font.name = HEAD_FONT
        st.font.size = Pt(size)
        st.font.bold = name != "Subtitle"
        st.font.italic = False
        st.font.color.rgb = ACCENT
        st.paragraph_format.keep_with_next = True
        st.paragraph_format.space_before = Pt(18 if name == "Heading 1" else 12)
        st.paragraph_format.space_after = Pt(6)
    for name in ("Source Code", "Verbatim Char"):
        if name in styles:
            styles[name].font.name = "Consolas"
            styles[name].font.size = Pt(9.5)
    if "Image Caption" in styles:
        cap = styles["Image Caption"]
        cap.font.size = Pt(9.5)
        cap.font.italic = True
        cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for section in doc.sections:
        section.page_width, section.page_height = Cm(21.0), Cm(29.7)
        section.left_margin = section.right_margin = Cm(2.3)
        section.top_margin = section.bottom_margin = Cm(2.2)
    doc.save(path)


def _set_cell_border(cell) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    borders = OxmlElement("w:tcBorders")
    for edge in ("top", "left", "bottom", "right"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:color"), BORDER)
        borders.append(el)
    tc_pr.append(borders)


def _shade(cell, fill: str) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    cell._tc.get_or_add_tcPr().append(shd)


def _add_page_number_footer(doc) -> None:
    for section in doc.sections:
        p = section.footer.paragraphs[0] if section.footer.paragraphs else section.footer.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run()
        for tag, text in (("begin", None), (None, "PAGE"), ("end", None)):
            if tag:
                fc = OxmlElement("w:fldChar")
                fc.set(qn("w:fldCharType"), tag)
                r._r.append(fc)
            else:
                it = OxmlElement("w:instrText")
                it.set(qn("xml:space"), "preserve")
                it.text = text
                r._r.append(it)
        r.font.size = Pt(9)


def _insert_contents(doc, before) -> None:
    """Writes a plain list of the level-1 and level-2 headings before `before`.

    A Word TOC field would need a manual "Update field" in every viewer, so the
    contents list is static text instead.
    """
    heads = [p for p in doc.paragraphs if p.style.name in ("Heading 1", "Heading 2")]
    title = before.insert_paragraph_before("Contents", style=before.style)
    title.paragraph_format.page_break_before = True
    for h in heads:
        p = before.insert_paragraph_before(h.text)
        p.paragraph_format.space_after = Pt(1)
        if h.style.name == "Heading 2":
            p.paragraph_format.left_indent = Cm(0.8)
        else:
            p.paragraph_format.space_before = Pt(5)
            for r in p.runs:
                r.font.bold = True


def _fit_columns(table, total_cm: float = 16.4) -> None:
    """Sizes columns by their longest text instead of pandoc's equal split."""
    ncols = len(table.columns)
    weights = []
    for c in range(ncols):
        longest = max(len(row.cells[c].text) for row in table.rows)
        weights.append(min(max(longest, 8), 70))
    tot = sum(weights)
    widths = [Cm(total_cm * w / tot) for w in weights]
    tbl_pr = table._tbl.tblPr
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tbl_pr.append(layout)
    grid = table._tbl.tblGrid
    for gc, w in zip(grid.findall(qn("w:gridCol")), widths):
        gc.set(qn("w:w"), str(int(w.twips)))
    for row in table.rows:
        for cell, w in zip(row.cells, widths):
            cell.width = w


def polish(path: str, toc: bool) -> None:
    doc = Document(path)
    for table in doc.tables:
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        _fit_columns(table)
        for i, row in enumerate(table.rows):
            for cell in row.cells:
                _set_cell_border(cell)
                if i == 0:
                    _shade(cell, HEADER_FILL)
                for para in cell.paragraphs:
                    para.paragraph_format.space_after = Pt(2)
                    for r in para.runs:
                        r.font.size = Pt(9.5)
                        if i == 0:
                            r.font.bold = True
    # Title page: page break after the title block (title, subtitle, authors, date).
    body = [p for p in doc.paragraphs]
    first_heading = next(p for p in body if p.style.name.startswith("Heading 1"))
    for p in body:
        if p.style.name in ("Title", "Subtitle", "Author", "Date"):
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title = next((p for p in body if p.style.name == "Title"), None)
    if title is not None:
        title.paragraph_format.space_before = Pt(160)
    if toc:
        _insert_contents(doc, first_heading)
    first_heading.paragraph_format.page_break_before = True
    _add_page_number_footer(doc)
    doc.save(path)


def build(src: str, name: str, toc: bool, ref: str) -> None:
    docx_path = os.path.join(OUT, name + ".docx")
    run(["pandoc", src, "-f", "markdown", "-t", "docx", "--reference-doc", ref,
         "--resource-path", DOCS, "-o", docx_path])
    polish(docx_path, toc)
    with tempfile.TemporaryDirectory() as profile:
        run(["soffice", f"-env:UserInstallation=file://{profile}", "--headless",
             "--convert-to", "pdf",
             "--outdir", OUT, docx_path])
    print("built", docx_path)


def main() -> None:
    for tool in ("pandoc", "soffice"):
        if shutil.which(tool) is None:
            sys.exit(f"{tool} not found on PATH")
    os.makedirs(OUT, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        ref = os.path.join(tmp, "reference.docx")
        make_reference(ref)
        build(os.path.join(DOCS, "report.md"), "SecuGraphy-Report", True, ref)
        build(os.path.join(DOCS, "SRS.md"), "SecuGraphy-SRS", True, ref)


if __name__ == "__main__":
    main()
