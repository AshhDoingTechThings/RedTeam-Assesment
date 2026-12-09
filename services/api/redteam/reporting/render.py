"""Report renderers: JSON, HTML (Jinja2, autoescaped) and PDF (ReportLab, pure Python)."""
from __future__ import annotations

import io
import json
from html import escape
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

_env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                   autoescape=select_autoescape(["html", "j2"]))

SEV_COLORS = {"critical": "#7f1d1d", "high": "#b91c1c", "medium": "#c2410c", "low": "#a16207", "info": "#475569"}
NAVY = colors.HexColor("#0b1730")


def render_json(report: dict[str, Any]) -> bytes:
    return json.dumps(report, indent=2, default=str).encode()


def render_html(report: dict[str, Any]) -> bytes:
    return _env.get_template("report.html.j2").render(r=report).encode()


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(str(text if text is not None else "")).replace("\n", "<br/>"), style)
