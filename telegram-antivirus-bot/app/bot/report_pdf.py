"""PDF rendering of scan reports, including Khmer text shaping."""

from pathlib import Path

from fpdf import FPDF
from fpdf.enums import WrapMode, XPos, YPos
from fpdf.fonts import TTFFont

from app.bot.report_text import format_size, verdict_title
from app.bot.translations import t
from app.scanners.base import FindingKind
from app.services.report_service import ReportData
from app.services.verdict_service import Verdict

FONTS = Path(__file__).resolve().parents[1] / "assets" / "fonts"
_COLORS = {
    Verdict.NO_THREATS: (22, 120, 70),
    Verdict.SUSPICIOUS: (190, 95, 0),
    Verdict.MALICIOUS: (185, 28, 28),
    Verdict.PARTIAL: (150, 110, 0),
    Verdict.FAILED: (60, 60, 60),
    Verdict.UNSUPPORTED: (90, 90, 90),
    Verdict.ENCRYPTED: (55, 65, 150),
}
_MAX_ITEMS = 50


class _Document(FPDF):
    def __init__(self, title: str) -> None:
        super().__init__(format="A4")
        self.set_margins(18, 18, 18)
        self.set_auto_page_break(True, margin=18)
        for family, file in (("Latin", "NotoSans"), ("Khmer", "NotoSansKhmer")):
            self.add_font(family, "", FONTS / f"{file}-Regular.ttf")
            self.add_font(family, "B", FONTS / f"{file}-Bold.ttf")
        self._glyphs = {
            code for font in self.fonts.values() if isinstance(font, TTFFont) for code in font.cmap
        }
        self.set_font("Latin", size=10)
        self.set_fallback_fonts(["Khmer"], exact_match=False)
        self.set_text_shaping(True)
        self.set_title(title)
        self.add_page()

    def footer(self) -> None:
        self.set_y(-13)
        self.set_font("Latin", size=8)
        self.current_font_is_set_on_page = False
        self.set_text_color(120)
        self.cell(0, 5, f"{self.page_no()} / {{nb}}", align="R")

    def prepare(self, text: str) -> str:
        """Substitute characters without a glyph and select the font again.

        After a line that ends in the fallback font, fpdf2 assumes the main font
        is still active in the page stream, which garbles the next line. Clearing
        the flag makes it write the font selection every time.
        """
        self.current_font_is_set_on_page = False
        text = text.replace("→", ">")
        return "".join(
            ch if ch in "\n\u200b\u200c\u200d" or ord(ch) in self._glyphs else "\ufffd"
            for ch in text
        )

    def line_of(
        self, text: str, *, size: float = 10, bold: bool = False, indent: float = 0
    ) -> None:
        self.set_font("Latin", "B" if bold else "", size)
        self.set_x(self.l_margin + indent)
        self.multi_cell(
            0, size * 0.62, self.prepare(text), align="L",
            new_x=XPos.LMARGIN, new_y=YPos.NEXT, wrapmode=WrapMode.WORD,
        )  # fmt: skip

    def heading(self, text: str) -> None:
        self.ln(3)
        self.set_text_color(40)
        self.line_of(text, size=12, bold=True)
        self.set_draw_color(210)
        self.line(self.l_margin, self.get_y() + 0.5, self.w - self.r_margin, self.get_y() + 0.5)
        self.ln(2)
        self.set_text_color(20)

    def pair(self, label: str, value: str) -> None:
        self.set_font("Latin", "B", 10)
        self.set_x(self.l_margin)
        top, page = self.get_y(), self.page
        self.multi_cell(48, 6.2, self.prepare(label), align="L", new_x=XPos.RIGHT, new_y=YPos.TOP)
        label_page = self.page
        self.set_xy(self.l_margin + 50, top if label_page == page else self.t_margin)
        self.set_font("Latin", "", 10)
        self.multi_cell(
            0, 6.2, self.prepare(value), align="L",
            new_x=XPos.LMARGIN, new_y=YPos.NEXT, wrapmode=WrapMode.WORD,
        )  # fmt: skip


def render_pdf(report: ReportData, language: str) -> bytes:
    def tr(key: str) -> str:
        return t(language, key)

    pdf = _Document(f"{tr('r_title')} {report.scan_id}")
    pdf.set_text_color(40)
    pdf.line_of(tr("r_title"), size=18, bold=True)
    pdf.ln(2)
    pdf.set_fill_color(*_COLORS[report.verdict])
    pdf.set_text_color(255)
    pdf.set_font("Latin", "B", 13)
    pdf.multi_cell(
        0, 11, pdf.prepare(f"  {verdict_title(language, report.verdict)}"), fill=True, align="L",
        new_x=XPos.LMARGIN, new_y=YPos.NEXT,
    )  # fmt: skip
    pdf.set_text_color(20)
    pdf.ln(3)
    pdf.pair(tr("r_file"), report.filename)
    pdf.pair(tr("r_type"), f"{report.identity.label} ({report.identity.mime})")
    pdf.pair(tr("r_size"), f"{format_size(report.identity.size)} ({report.identity.size} B)")
    pdf.pair("SHA-256", report.sha256)
    pdf.pair(tr("r_id"), report.scan_id)
    pdf.pair(tr("r_time"), f"{report.scanned_at:%Y-%m-%d %H:%M:%S} UTC")
    pdf.pair(tr("r_duration"), f"{report.duration_ms / 1000:.1f} s")
    date = f" ({report.signature_date:%Y-%m-%d})" if report.signature_date else ""
    pdf.pair(tr("r_signatures"), (report.signature_version or tr("r_unknown")) + date)
    pdf.pair(tr("r_coverage"), tr(f"cov_{report.coverage.value}"))
    if report.from_cache:
        pdf.line_of(tr("r_reused"), size=9)

    for kind, title in (
        (FindingKind.CONFIRMED, "r_threats"),
        (FindingKind.HEURISTIC, "r_suspicious"),
        (FindingKind.WARNING, "r_warnings"),
    ):
        items = report.findings(kind)
        if not items:
            if kind is not FindingKind.WARNING:
                pdf.heading(tr(title))
                pdf.line_of(tr("r_none"))
            continue
        pdf.heading(tr(title))
        for engine, finding in items[:_MAX_ITEMS]:
            pdf.line_of(f"{finding.name}  ({tr(f'engine_{engine}')})", bold=True)
            if finding.object_path:
                pdf.line_of(f"{tr('r_inside')} {finding.object_path}", size=9, indent=5)
            if finding.evidence:
                pdf.line_of(finding.evidence, size=9, indent=5)
            pdf.ln(1)
        if len(items) > _MAX_ITEMS:
            pdf.line_of(t(language, "r_more", count=len(items) - _MAX_ITEMS))

    pdf.heading(tr("r_engines"))
    for result in report.results:
        version = f" · {result.version}" if result.version else ""
        pdf.line_of(
            f"{tr(f'engine_{result.engine}')}: {tr(f'es_{result.status.value}')}"
            f" · {result.duration_ms / 1000:.1f} s{version}"
        )
        for error in result.errors[:5]:
            pdf.line_of(error, size=9, indent=5)
        for item in result.limitations[:10]:
            detail = f" – {item.detail}" if item.detail else ""
            pdf.line_of(f"{tr(f'lim_{item.code.value}')}{detail}", size=9, indent=5)

    pdf.heading(tr("r_action"))
    pdf.line_of(tr(f"action_{report.verdict.value}"))
    pdf.ln(2)
    pdf.set_text_color(90)
    pdf.line_of(tr("disclaimer"), size=9)
    return bytes(pdf.output())
