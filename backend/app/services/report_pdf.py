"""PDF security report (pure rendering: no database access).

SECURITY: reportlab's Paragraph interprets a small markup language, including <img src=...> which reads local
files. Every user-controlled string therefore goes through `esc()` (markup-escaped, Latin-1 safe). A dedicated
test injects markup in names/labels/evidence to prove it is rendered as inert text.
"""
import io
from dataclasses import dataclass, field
from datetime import datetime
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.lineplots import LinePlot
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from app.schemas.security import ActionOut, HistoryPoint, ScoreOut
from app.services.report_text import ATYPE, CONF, LEVEL, METHOD, PROFILE, SEV, STATUS, VSTATE, T

NAVY, EMERALD, INK, MUTED, LINE = colors.HexColor("#0a0f1c"), colors.HexColor("#10b981"), colors.HexColor("#111827"), colors.HexColor("#6b7280"), colors.HexColor("#e5e7eb")
SEV_COLOR = {"critical": "#ef4444", "high": "#f97316", "medium": "#f59e0b", "low": "#64748b", "info": "#3b82f6"}
LEVEL_COLOR = {"good": "#059669", "fair": "#d97706", "poor": "#ea580c", "critical": "#dc2626", "unmeasured": "#6b7280"}
SEVERITIES = ["critical", "high", "medium", "low", "info"]


def latin(text) -> str:
    """Helvetica (WinAnsi) cannot draw every character: replace the rest instead of crashing or drawing boxes."""
    return "".join(c if c >= " " or c in "\n\t" else " " for c in str(text if text is not None else "")).encode("cp1252", "replace").decode("cp1252")


def esc(text, limit: int = 2000) -> str:
    return escape(latin(text)[:limit])


@dataclass
class AssetRow:
    value: str
    type: str
    state: str
    method: str | None = None
    expires_at: datetime | None = None
    last_scan_at: datetime | None = None
    profile: str | None = None
    score: int | None = None


@dataclass
class FindingRow:
    ref: str
    title: str
    severity: str
    confidence: str
    status: str
    asset: str
    category: str
    check_id: str
    description: str
    impact: str
    remediation: str
    evidence: dict
    first_detected_at: datetime
    status_note: str | None = None


@dataclass
class ReportData:
    org_name: str
    title: str
    language: str
    timezone: str
    generated_at: datetime
    requested_by: str
    score: ScoreOut
    assets: list[AssetRow]
    active: list[FindingRow]
    accepted: list[FindingRow]
    status_counts: dict[str, int]
    actions: list[ActionOut]
    history: list[HistoryPoint]
    partial_scope: bool
    new_30d: int
    resolved_30d: int
    include_evidence: bool = True
    max_findings: int = 100
    extra: dict = field(default_factory=dict)


def _styles():
    base = ParagraphStyle("base", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK, spaceAfter=4)
    return {
        "base": base,
        "small": ParagraphStyle("small", parent=base, fontSize=8.2, leading=11, textColor=MUTED),
        "h1": ParagraphStyle("h1", parent=base, fontName="Helvetica-Bold", fontSize=15, leading=19, textColor=NAVY, spaceBefore=4, spaceAfter=8),
        "h2": ParagraphStyle("h2", parent=base, fontName="Helvetica-Bold", fontSize=10.5, leading=14, spaceBefore=8, spaceAfter=4),
        "cell": ParagraphStyle("cell", parent=base, fontSize=8.5, leading=11.5),
        "cellb": ParagraphStyle("cellb", parent=base, fontName="Helvetica-Bold", fontSize=8.5, leading=11.5, textColor=colors.white),
        "mono": ParagraphStyle("mono", parent=base, fontName="Courier", fontSize=7.6, leading=10, textColor=INK),
        "bullet": ParagraphStyle("bullet", parent=base, leftIndent=10, bulletIndent=0, spaceAfter=3),
    }


def fmt_dt(dt: datetime | None, lang: str, tz: str, date_only: bool = False) -> str:
    if dt is None:
        return "-"
    try:
        local = dt.astimezone(ZoneInfo(tz))
    except Exception:  # noqa: BLE001
        local = dt
    if lang == "fr":
        return local.strftime("%d/%m/%Y" if date_only else "%d/%m/%Y %H:%M")
    return local.strftime("%Y-%m-%d" if date_only else "%Y-%m-%d %H:%M")


def _table(rows, widths, st, header=True, align_right=()):
    data = [[Paragraph(c if isinstance(c, str) else str(c), st["cellb" if (header and i == 0) else "cell"]) for c in r] for i, r in enumerate(rows)]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.3, LINE),
             ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("LEFTPADDING", (0, 0), (-1, -1), 5)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), NAVY)]
    for i in range(1 if header else 0, len(rows)):
        if i % 2 == 0:
            style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f9fafb")))
    t.setStyle(TableStyle(style))
    return t


def _bar_chart(counts: dict[str, int], lang: str) -> Drawing:
    d = Drawing(440, 150)
    ch = VerticalBarChart()
    ch.x, ch.y, ch.width, ch.height = 30, 25, 390, 105
    ch.data = [[counts.get(s, 0) for s in SEVERITIES]]
    ch.categoryAxis.categoryNames = [latin(SEV[lang][s]) for s in SEVERITIES]
    ch.categoryAxis.labels.fontName = "Helvetica"
    ch.categoryAxis.labels.fontSize = 8
    ch.valueAxis.valueMin = 0
    top = max(counts.values() or [0])
    ch.valueAxis.valueMax = max(4, top + 1)
    ch.valueAxis.valueStep = max(1, (max(4, top + 1)) // 4)
    ch.valueAxis.labels.fontSize = 8
    ch.bars.strokeColor = None
    for i, s in enumerate(SEVERITIES):
        ch.bars[(0, i)].fillColor = colors.HexColor(SEV_COLOR[s])
    ch.barWidth = 28
    d.add(ch)
    return d


def _line_chart(points: list[HistoryPoint], lang: str, tz: str) -> Drawing:
    d = Drawing(440, 150)
    lp = LinePlot()
    lp.x, lp.y, lp.width, lp.height = 35, 25, 385, 100
    lp.data = [[(i, p.score) for i, p in enumerate(points)]]
    lp.lines[0].strokeColor = EMERALD
    lp.lines[0].strokeWidth = 2
    lp.yValueAxis.valueMin, lp.yValueAxis.valueMax, lp.yValueAxis.valueStep = 0, 100, 25
    lp.yValueAxis.labels.fontSize = 8
    lp.xValueAxis.valueMin, lp.xValueAxis.valueMax = 0, max(1, len(points) - 1)
    lp.xValueAxis.valueStep = 1
    lp.xValueAxis.labels.fontSize = 7
    lp.xValueAxis.labelTextFormat = lambda v: latin(fmt_dt(points[int(v)].at, lang, tz, True)) if 0 <= int(v) < len(points) and v == int(v) else ""
    d.add(lp)
    d.add(String(35, 135, "0-100", fontSize=7, fillColor=MUTED))
    return d


def _flat(d: dict, prefix: str = "") -> list[str]:
    out = []
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out += _flat(v, key + ".")
        elif isinstance(v, list):
            out.append(f"{key}: " + ", ".join(str(x)[:60] for x in v[:8]) + (" ..." if len(v) > 8 else ""))
        else:
            out.append(f"{key}: {str(v)[:180]}")
    return out[:12]


def build_pdf(data: ReportData) -> bytes:
    lang = data.language if data.language in T else "fr"
    t, st = T[lang], _styles()
    buf = io.BytesIO()
    doc = BaseDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=22 * mm, bottomMargin=18 * mm,
                          title=latin(data.title)[:200], author="CyberGuard", subject=latin(data.org_name)[:200], creator="CyberGuard")
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="f", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    s = data.score
    when = fmt_dt(data.generated_at, lang, data.timezone)

    def cover(c, _doc):
        w, h = A4
        c.setFillColor(NAVY); c.rect(0, 0, w, h, stroke=0, fill=1)
        c.setFillColor(EMERALD); c.rect(18 * mm, h - 62 * mm, 22 * mm, 1.6 * mm, stroke=0, fill=1)
        c.setFillColor(colors.white); c.setFont("Helvetica-Bold", 30); c.drawString(18 * mm, h - 80 * mm, latin(t["cover_title"]))
        c.setFont("Helvetica", 12); c.setFillColor(colors.HexColor("#9ca3af")); c.drawString(18 * mm, h - 90 * mm, latin(t["cover_sub"]))
        c.setFillColor(colors.HexColor("#9ca3af")); c.setFont("Helvetica", 9); c.drawString(18 * mm, h - 125 * mm, latin(t["prepared_for"]).upper())
        c.setFillColor(colors.white); c.setFont("Helvetica-Bold", 20); c.drawString(18 * mm, h - 134 * mm, latin(data.org_name)[:48])
        c.setFillColor(colors.HexColor("#9ca3af")); c.setFont("Helvetica", 10)
        c.drawString(18 * mm, h - 146 * mm, f"{latin(t['generated_on'])} {when}")
        c.drawString(18 * mm, h - 152 * mm, f"{latin(t['by'])} {latin(data.requested_by)[:60]}")
        c.setFillColor(colors.HexColor(LEVEL_COLOR[s.level])); c.setFont("Helvetica-Bold", 54)
        c.drawString(18 * mm, 95 * mm, "-" if s.score is None else str(s.score))
        c.setFillColor(colors.HexColor("#9ca3af")); c.setFont("Helvetica", 11)
        c.drawString(18 * mm, 85 * mm, f"{latin(t['score_label'])} - {latin(LEVEL[lang][s.level])}")
        c.setFont("Helvetica", 9); c.drawString(18 * mm, 18 * mm, f"CyberGuard - {latin(t['confidential'])}")

    def body(c, d):
        w, h = A4
        c.setStrokeColor(LINE); c.line(18 * mm, h - 16 * mm, w - 18 * mm, h - 16 * mm)
        c.setFont("Helvetica-Bold", 8); c.setFillColor(NAVY); c.drawString(18 * mm, h - 13 * mm, "CyberGuard")
        c.setFont("Helvetica", 8); c.setFillColor(MUTED)
        c.drawRightString(w - 18 * mm, h - 13 * mm, latin(data.org_name)[:60])
        c.line(18 * mm, 14 * mm, w - 18 * mm, 14 * mm)
        c.drawString(18 * mm, 9.5 * mm, latin(t["confidential"]))
        c.drawRightString(w - 18 * mm, 9.5 * mm, f"{latin(t['page'])} {d.page - 1}")

    doc.addPageTemplates([PageTemplate(id="cover", frames=[frame], onPage=cover), PageTemplate(id="body", frames=[frame], onPage=body)])
    P = lambda text, style="base": Paragraph(text, st[style])  # noqa: E731
    H1 = lambda n, key: [P(f"{n}. {esc(t[key])}", "h1")]  # noqa: E731
    story: list = [Spacer(1, 1), NextPageTemplate("body"), PageBreak()]

    # report info (org name + date) -------------------------------------------------
    story += [P(esc(data.title), "h1"),
              _table([[esc(t["prepared_for"]), esc(data.org_name)], [esc(t["generated_on"]), esc(when)], [esc(t["by"]), esc(data.requested_by)],
                      [esc(t["tz"]), esc(data.timezone)]], [45 * mm, 125 * mm], st, header=False), Spacer(1, 8)]

    # 1 scope ----------------------------------------------------------------------
    story += H1(1, "s1") + [P(esc(t["scope_intro"]))]
    rows = [[esc(t["col_asset"]), esc(t["col_type"]), esc(t["col_auth"]), esc(t["col_last"])]]
    for a in data.assets:
        auth = esc(VSTATE[lang].get(a.state, a.state)) + (f" - {esc(METHOD[lang].get(a.method or '', a.method or ''))}" if a.method else "")
        if a.expires_at:
            auth += f" ({esc(t['until'])} {esc(fmt_dt(a.expires_at, lang, data.timezone, True))})"
        last = (f"{esc(fmt_dt(a.last_scan_at, lang, data.timezone, True))} ({esc(PROFILE[lang].get(a.profile or '', a.profile or ''))})" if a.last_scan_at else esc(t["never"]))
        rows.append([esc(a.value), esc(ATYPE[lang].get(a.type, a.type)), auth, last])
    story += [Spacer(1, 4), _table(rows, [56 * mm, 26 * mm, 50 * mm, 38 * mm], st) if data.assets else P(esc(t["no_assets"]), "small")]

    # 2 executive summary ----------------------------------------------------------
    sev = s.open_by_severity
    open_total = sum(sev.values())
    lines = []
    if s.score is None:
        lines.append(t["exec_none"])
    else:
        lines.append(t["exec_score"].format(score=s.score, level=LEVEL[lang][s.level], m=s.assets_measured, v=s.assets_verified))
        lines.append(t["exec_counts"].format(n=open_total, c=sev["critical"], h=sev["high"], m=sev["medium"], l=sev["low"]) if open_total else t["exec_clean"])
    if len(data.history) >= 2 and not data.partial_scope:
        a, b = data.history[0].score, data.history[-1].score
        lines.append(t["exec_trend_up" if b > a else "exec_trend_down" if b < a else "exec_trend_flat"].format(a=a, b=b))
    if s.accepted_risk_count:
        lines.append(t["exec_accepted"].format(n=s.accepted_risk_count))
    if s.oldest_measure_days and s.oldest_measure_days > 30:
        lines.append(t["exec_stale"].format(d=s.oldest_measure_days))
    story += [Spacer(1, 10)] + H1(2, "s2") + [P(esc(x)) for x in lines]
    if data.actions:
        story += [Spacer(1, 4), P(esc(t["exec_priorities"]), "h2")] + [Paragraph(esc(f"{a.title} ({', '.join(a.assets[:3])})"), st["bullet"], bulletText="-") for a in data.actions[:3]]

    # 3 score ----------------------------------------------------------------------
    story += [PageBreak()] + H1(3, "s3")
    big = ParagraphStyle("big", parent=st["base"], fontName="Helvetica-Bold", fontSize=34, leading=38, textColor=colors.HexColor(LEVEL_COLOR[s.level]))
    story += [Paragraph("-" if s.score is None else esc(t["score_big"].format(score=s.score)), big), P(esc(t["score_level"].format(level=LEVEL[lang][s.level]))),
              P(esc(t["score_cov"].format(m=s.assets_measured, v=s.assets_verified)), "small"), Spacer(1, 4), P(esc(t["score_note"]), "small")]
    if s.per_asset:
        story += [P(esc(t["per_asset"]), "h2"), _table([[esc(t["col_asset"]), esc(t["col_score"]), esc(t["col_open"])]] + [
            [esc(a.value), esc(a.score), esc(", ".join(f"{SEV[lang][k]} {v}" for k, v in a.open_by_severity.items() if v) or "0")] for a in s.per_asset],
            [80 * mm, 22 * mm, 68 * mm], st)]

    # 4 inventory ------------------------------------------------------------------
    types, states = {}, {}
    for a in data.assets:
        types[a.type] = types.get(a.type, 0) + 1
        states[a.state] = states.get(a.state, 0) + 1
    story += [Spacer(1, 10)] + H1(4, "s4")
    story += [P(esc(t["inv_types"]), "h2"), _table([[esc(t["col_type"]), esc(t["col_count"])]] + [[esc(ATYPE[lang].get(k, k)), esc(v)] for k, v in sorted(types.items())], [80 * mm, 30 * mm], st)]
    story += [P(esc(t["inv_states"]), "h2"), _table([[esc(t["col_status"]), esc(t["col_count"])]] + [[esc(VSTATE[lang].get(k, k)), esc(v)] for k, v in sorted(states.items())], [80 * mm, 30 * mm], st)]

    # 5 distribution ---------------------------------------------------------------
    story += [PageBreak()] + H1(5, "s5") + [P(esc(t["dist_title"]), "h2"), _bar_chart(sev, lang),
              _table([[esc(t["col_sev"]), esc(t["col_count"])]] + [[esc(SEV[lang][k]), esc(sev[k])] for k in SEVERITIES], [80 * mm, 30 * mm], st),
              P(esc(t["dist_status"]), "h2"),
              _table([[esc(t["col_status"]), esc(t["col_count"])]] + [[esc(STATUS[lang][k]), esc(data.status_counts.get(k, 0))] for k in STATUS[lang]], [80 * mm, 30 * mm], st),
              P(esc(t["accepted_title"]), "h2")]
    if data.accepted:
        story.append(_table([[esc(t["col_ref"]), esc(t["f_asset"]), esc(t["f_desc"])]] + [[esc(f.ref), esc(f.asset), esc(f"{f.title} - {f.status_note or ''}")] for f in data.accepted[:30]], [26 * mm, 48 * mm, 96 * mm], st))
    else:
        story.append(P(esc(t["accepted_none"]), "small"))

    # 6 critical + high ------------------------------------------------------------
    crit = [f for f in data.active if f.severity in ("critical", "high")]
    shown = crit[:data.max_findings]
    story += [PageBreak()] + H1(6, "s6")
    if not crit:
        story.append(P(esc(t["no_crit"])))
    for f in shown:
        head = Table([[Paragraph(f'<font color="{SEV_COLOR[f.severity]}"><b>{esc(SEV[lang][f.severity]).upper()}</b></font>  {esc(f.title)}', st["base"]),
                       Paragraph(esc(f.ref), st["small"])]], colWidths=[140 * mm, 30 * mm], hAlign="LEFT")
        head.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 0.6, colors.HexColor(SEV_COLOR[f.severity])), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(KeepTogether([head, Spacer(1, 3),
            P(f"<b>{esc(t['f_asset'])}:</b> {esc(f.asset)} &nbsp; <b>{esc(t['f_conf'])}:</b> {esc(CONF[lang][f.confidence])} &nbsp; <b>{esc(t['f_since'])}:</b> {esc(fmt_dt(f.first_detected_at, lang, data.timezone, True))}", "small"),
            P(f"<b>{esc(t['f_desc'])}:</b> {esc(f.description, 700)}"), P(f"<b>{esc(t['f_impact'])}:</b> {esc(f.impact, 500)}"), Spacer(1, 8)]))
    if len(crit) > len(shown):
        story.append(P(esc(t["more_findings"].format(n=len(crit) - len(shown))), "small"))

    # 7 evidence -------------------------------------------------------------------
    story += [PageBreak()] + H1(7, "s7")
    if not data.include_evidence:
        story.append(P(esc(t["evidence_off"])))
    elif not shown:
        story.append(P(esc(t["evidence_none"])))
    else:
        story.append(P(esc(t["evidence_intro"]), "small"))
        for f in shown:
            ev = _flat(f.evidence or {})
            story.append(KeepTogether([P(f"<b>{esc(f.ref)}</b> - {esc(f.title)} ({esc(f.asset)})", "base")] +
                                      [P(esc(line, 200), "mono") for line in (ev or ["-"])] + [Spacer(1, 6)]))

    # 8 remediation ----------------------------------------------------------------
    story += [PageBreak()] + H1(8, "s8") + [P(esc(t["reco_intro"]), "small"), Spacer(1, 4)]
    if not data.actions:
        story.append(P(esc(t["reco_none"])))
    for i, a in enumerate(data.actions, 1):
        story.append(KeepTogether([P(f'<b>{i}. {esc(a.title)}</b> <font color="{SEV_COLOR[a.severity]}">[{esc(SEV[lang].get(a.severity, a.severity))}]</font> - {esc(t["reco_gain"].format(n=a.score_gain))}'),
                                   P(esc(t["reco_assets"].format(a=", ".join(a.assets[:6]))), "small"), P(esc(a.remediation, 600)), Spacer(1, 7)]))

    # 9 history --------------------------------------------------------------------
    story += [PageBreak()] + H1(9, "s9")
    if data.partial_scope:
        story.append(P(esc(t["hist_partial"])))
    elif len(data.history) < 2:
        story.append(P(esc(t["hist_none"])))
    else:
        story += [_line_chart(data.history[-20:], lang, data.timezone), P(esc(t["hist_table"]), "h2"),
                  _table([[esc(t["col_date"]), esc(t["col_score"]), esc(t["col_open"])]] + [[esc(fmt_dt(h.at, lang, data.timezone)), esc(h.score), esc(h.open_total)] for h in reversed(data.history[-8:])], [60 * mm, 30 * mm, 30 * mm], st)]
    story.append(P(esc(t["hist_30"].format(n=data.new_30d, r=data.resolved_30d))))

    # 10 disclaimer + methodology --------------------------------------------------
    story += [PageBreak()] + H1(10, "s10")
    story += [P(esc(t[k].format(v=s.method_version) if k == "disc_6" else t[k])) for k in ("disc_1", "disc_2", "disc_3", "disc_4", "disc_5", "disc_6")]
    story += [Spacer(1, 3), P(esc(t["disc_weights"]), "h2"),
              _table([[esc(t["col_sev"]), "x"]] + [[esc(SEV[lang][k]), esc(s.weights[k])] for k in SEVERITIES], [60 * mm, 30 * mm], st),
              Spacer(1, 6), P(esc(t["disc_7"])), P(esc(t["disc_8"]), "small")]
    doc.build(story)
    return buf.getvalue()
