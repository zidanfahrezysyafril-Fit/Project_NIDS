"""
Native Styled Excel (.xlsx) Exporter for Verix NIDS & WAF Security Alert Reports.
Pure-Python Office Open XML (OOXML) generator - zero external dependencies required,
produces crisp, fully styled Microsoft Excel workbooks with:
- Branded Deep Emerald Verix SOC title & metadata banner
- Color-coded KPI summary strip (Total, Kritis, Tinggi, Peringatan, Diblokir/Ditangani)
- Styled Emerald table headers with Freeze Panes & AutoFilter
- Pre-fitted column widths (no '########' dates or truncated columns)
- Wrap text, zebra striping, monospace IP/payload styling, color-coded Severity/Status badges
- Anti-Excel formula injection protection for malicious payloads
"""
import io
import math
import zipfile
from datetime import datetime, timedelta
from xml.sax.saxutils import escape as xml_escape


def _safe_excel_text(value):
    """Sanitize cell text against Excel formula injection and invalid XML control chars."""
    if value is None:
        return '-'
    s = str(value)
    # Remove ASCII control characters forbidden in XML 1.0 (keep tab, LF, CR)
    s = ''.join(ch for ch in s if ch in ('\t', '\n', '\r') or ord(ch) >= 32)
    s_strip = s.strip()
    if not s_strip:
        return '-'
    if s_strip[0] in ('=', '+', '-', '@'):
        return "'" + s
    return s


def _col_letter(idx_1based):
    """Convert 1-based column index (1 -> A, 15 -> O) to Excel column letters."""
    res = ''
    n = idx_1based
    while n > 0:
        n, rem = divmod(n - 1, 26)
        res = chr(65 + rem) + res
    return res


def _build_styles_xml():
    """Build xl/styles.xml with Verix Emerald SOC visual palette."""
    # Font indices:
    # 0: Default Calibri 10pt (#0C1A16)
    # 1: Banner Title Calibri 14pt Bold White
    # 2: Sub-banner Calibri 10pt Bold (#065F46)
    # 3: Header Calibri 10pt Bold White
    # 4: Mono Consolas 9.5pt (#0C1A16)
    # 5: Mono Emerald Consolas 9.5pt Bold (#047857)
    # 6: Critical Bold Calibri 10pt (#B91C1C)
    # 7: High Bold Calibri 10pt (#C2410C)
    # 8: Warning Bold Calibri 10pt (#B45309)
    # 9: Success Bold Calibri 10pt (#047857)
    # 10: Info Bold Calibri 10pt (#0369A1)
    # 11: Dark Bold Calibri 10pt (#0C1A16)

    # Fill indices:
    # 0: none, 1: gray125 (required by OOXML spec)
    # 2: Deep Emerald (#064E3B) - Title Banner
    # 3: Mint Soft (#ECFDF5) - Sub-banner & KPI Total
    # 4: Emerald Header (#047857) - Table Header
    # 5: White (#FFFFFF) - Even row
    # 6: Zebra Mint (#F8FBFA) - Odd row
    # 7: Soft Red (#FEE2E2) - Critical / Terdeteksi
    # 8: Soft Orange (#FFEDD5) - High
    # 9: Soft Amber (#FEF3C7) - Warning / False Positive
    # 10: Soft Green (#DCFCE7) - Diblokir / Ditangani
    # 11: Soft Sky (#E0F2FE) - Info KPI

    # Border indices:
    # 0: none
    # 1: Thin light border (#DCE7E2)
    # 2: Header bottom border (#064E3B)
    # 3: KPI card border (#C2D6CE)

    # cellXfs (style indices):
    # 0: default
    # 1: Title Banner (font 1, fill 2, left/vcenter)
    # 2: Sub-banner (font 2, fill 3, border 3, left/vcenter)
    # 3: KPI Total (font 2, fill 3, border 3, center/vcenter)
    # 4: KPI Critical (font 6, fill 7, border 3, center/vcenter)
    # 5: KPI High (font 7, fill 8, border 3, center/vcenter)
    # 6: KPI Warning (font 10, fill 11, border 3, center/vcenter)
    # 7: KPI Blocked (font 9, fill 10, border 3, center/vcenter)
    # 8: Table Header Center (font 3, fill 4, border 2, center/vcenter, wrap)
    # 9: Table Header Left (font 3, fill 4, border 2, left/vcenter, wrap)
    # 10: Data Center Even (font 0, fill 5, border 1, center/vcenter, wrap)
    # 11: Data Center Odd (font 0, fill 6, border 1, center/vcenter, wrap)
    # 12: Data Left Even (font 0, fill 5, border 1, left/vcenter, wrap)
    # 13: Data Left Odd (font 0, fill 6, border 1, left/vcenter, wrap)
    # 14: Data Bold Left Even (font 11, fill 5, border 1, left/vcenter, wrap)
    # 15: Data Bold Left Odd (font 11, fill 6, border 1, left/vcenter, wrap)
    # 16: Mono Left Even (font 4, fill 5, border 1, left/vcenter, wrap)
    # 17: Mono Left Odd (font 4, fill 6, border 1, left/vcenter, wrap)
    # 18: Mono Emerald Left Even (font 5, fill 5, border 1, left/vcenter, wrap)
    # 19: Mono Emerald Left Odd (font 5, fill 6, border 1, left/vcenter, wrap)
    # 20: Badge Critical (font 6, fill 7, border 1, center/vcenter, wrap)
    # 21: Badge High (font 7, fill 8, border 1, center/vcenter, wrap)
    # 22: Badge Warning (font 8, fill 9, border 1, center/vcenter, wrap)
    # 23: Badge Success (font 9, fill 10, border 1, center/vcenter, wrap)
    # 24: Empty state banner (font 2, fill 3, border 1, center/vcenter)

    return '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="12">
    <font><sz val="10"/><color rgb="FF0C1A16"/><name val="Calibri"/></font>
    <font><b/><sz val="14"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF065F46"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><sz val="9.5"/><color rgb="FF0C1A16"/><name val="Consolas"/></font>
    <font><b/><sz val="9.5"/><color rgb="FF047857"/><name val="Consolas"/></font>
    <font><b/><sz val="10"/><color rgb="FFB91C1C"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FFC2410C"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FFB45309"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF047857"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF0369A1"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF0C1A16"/><name val="Calibri"/></font>
  </fonts>
  <fills count="12">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF064E3B"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFECFDF5"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF047857"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFFFFFF"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF8FBFA"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFEE2E2"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFFEDD5"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFEF3C7"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFDCFCE7"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFE0F2FE"/><bgColor indexed="64"/></patternFill></fill>
  </fills>
  <borders count="4">
    <border><left/><right/><top/><bottom/><diagonal/></border>
    <border>
      <left style="thin"><color rgb="FFDCE7E2"/></left>
      <right style="thin"><color rgb="FFDCE7E2"/></right>
      <top style="thin"><color rgb="FFDCE7E2"/></top>
      <bottom style="thin"><color rgb="FFDCE7E2"/></bottom>
      <diagonal/>
    </border>
    <border>
      <left style="thin"><color rgb="FF065F46"/></left>
      <right style="thin"><color rgb="FF065F46"/></right>
      <top style="thin"><color rgb="FF065F46"/></top>
      <bottom style="medium"><color rgb="FF064E3B"/></bottom>
      <diagonal/>
    </border>
    <border>
      <left style="thin"><color rgb="FFC2D6CE"/></left>
      <right style="thin"><color rgb="FFC2D6CE"/></right>
      <top style="thin"><color rgb="FFC2D6CE"/></top>
      <bottom style="thin"><color rgb="FFC2D6CE"/></bottom>
      <diagonal/>
    </border>
  </borders>
  <cellStyleXfs count="1">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>
  </cellStyleXfs>
  <cellXfs count="25">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="left" vertical="center" indent="1"/></xf>
    <xf numFmtId="0" fontId="2" fillId="3" borderId="3" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" indent="1"/></xf>
    <xf numFmtId="0" fontId="2" fillId="3" borderId="3" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
    <xf numFmtId="0" fontId="6" fillId="7" borderId="3" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
    <xf numFmtId="0" fontId="7" fillId="8" borderId="3" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
    <xf numFmtId="0" fontId="10" fillId="11" borderId="3" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
    <xf numFmtId="0" fontId="9" fillId="10" borderId="3" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
    <xf numFmtId="0" fontId="3" fillId="4" borderId="2" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="3" fillId="4" borderId="2" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="11" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="11" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="4" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="4" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="5" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="5" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="6" fillId="7" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="7" fillId="8" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="8" fillId="9" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="9" fillId="10" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="2" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
  </cellXfs>
  <cellStyles count="1">
    <cellStyle name="Normal" xfId="0" builtinId="0"/>
  </cellStyles>
</styleSheet>'''


def _cell_inline_str(col_idx, row_idx, text, style_idx):
    ref = f'{_col_letter(col_idx)}{row_idx}'
    safe_xml = xml_escape(str(text))
    return f'<c r="{ref}" t="inlineStr" s="{style_idx}"><is><t xml:space="preserve">{safe_xml}</t></is></c>'


def _cell_num(col_idx, row_idx, num_val, style_idx):
    ref = f'{_col_letter(col_idx)}{row_idx}'
    return f'<c r="{ref}" s="{style_idx}"><v>{num_val}</v></c>'


def build_alerts_xlsx(site, rows_data, lang='id', scope_label=''):
    """
    Generate a styled native Excel (.xlsx) workbook as bytes.

    rows_data: list of dicts with keys:
        no, alert_id, website, date_str, time_str, attack_type, severity,
        status, source_ip, endpoint, payload, pattern, confidence_str,
        detector, notes
    """
    is_en = (lang == 'en')
    now_wib = (datetime.utcnow() + timedelta(hours=7)).strftime('%d-%m-%Y %H:%M:%S WIB')

    total_cnt = len(rows_data)
    crit_cnt = sum(1 for r in rows_data if 'kritis' in (r.get('severity') or '').lower() or 'critical' in (r.get('severity') or '').lower())
    high_cnt = sum(1 for r in rows_data if 'tinggi' in (r.get('severity') or '').lower() or 'high' in (r.get('severity') or '').lower())
    warn_cnt = total_cnt - crit_cnt - high_cnt
    blocked_cnt = sum(1 for r in rows_data if any(k in (r.get('status') or '').lower() for k in ('diblokir', 'ditangani', 'blocked', 'resolved')))

    if is_en:
        title_text = f"VERIX NIDS & WAF - SECURITY INCIDENT LOG REPORT{(' (' + scope_label.upper() + ')') if scope_label else ''}"
        sub_text = f"Target Website: {site.name} ({site.url})   |   Generated: {now_wib}   |   Total Incidents: {total_cnt}"
        headers = [
            'No', 'Alert ID', 'Website', 'Date (WIB)', 'Time (WIB)',
            'Attack Type', 'Severity', 'Status', 'Source IP',
            'Target Endpoint', 'Payload Sample', 'Detected Pattern',
            'Confidence', 'Detector Source', 'Notes'
        ]
        kpi_cells = [
            (1, 3, f"Total Incidents: {total_cnt}", 3),
            (4, 6, f"Critical: {crit_cnt}", 4),
            (7, 9, f"High: {high_cnt}", 5),
            (10, 12, f"Warning / Other: {warn_cnt}", 6),
            (13, 15, f"Blocked / Resolved: {blocked_cnt}", 7),
        ]
        empty_text = "No security incidents recorded for the selected filters."
        sheet_name = "Security Alerts"
    else:
        title_text = f"VERIX NIDS & WAF - LAPORAN LOG INSIDEN KEAMANAN{(' (' + scope_label.upper() + ')') if scope_label else ''}"
        sub_text = f"Website Target: {site.name} ({site.url})   |   Dicetak: {now_wib}   |   Total Insiden: {total_cnt}"
        headers = [
            'No', 'ID Alert', 'Website', 'Tanggal (WIB)', 'Jam (WIB)',
            'Jenis Serangan', 'Tingkat Bahaya', 'Status', 'IP Sumber',
            'Endpoint Target', 'Sampel Payload', 'Pola Terdeteksi',
            'Keyakinan', 'Sumber Detektor', 'Catatan'
        ]
        kpi_cells = [
            (1, 3, f"Total Insiden: {total_cnt}", 3),
            (4, 6, f"Kritis: {crit_cnt}", 4),
            (7, 9, f"Tinggi: {high_cnt}", 5),
            (10, 12, f"Peringatan / Lainnya: {warn_cnt}", 6),
            (13, 15, f"Diblokir / Ditangani: {blocked_cnt}", 7),
        ]
        empty_text = "Belum ada insiden serangan yang tercatat untuk filter ini."
        sheet_name = "Log Insiden Verix"

    # Fixed generous column widths (15 columns A..O) so dates never show ######## and IPv6/payloads fit cleanly
    col_widths = [6, 10, 18, 15, 13, 18, 15, 16, 28, 28, 44, 34, 13, 28, 40]
    cols_xml = '<cols>' + ''.join(
        f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>'
        for i, w in enumerate(col_widths, start=1)
    ) + '</cols>'

    rows_xml = []
    merges = ['A1:O1', 'A2:O2']

    # Row 1: Deep Emerald Title Banner
    r1_cells = [_cell_inline_str(1, 1, title_text, 1)] + [
        f'<c r="{_col_letter(c)}1" s="1"/>' for c in range(2, 16)
    ]
    rows_xml.append(f'<row r="1" ht="34" customHeight="1">{"".join(r1_cells)}</row>')

    # Row 2: Website & Timestamp Sub-banner
    r2_cells = [_cell_inline_str(1, 2, sub_text, 2)] + [
        f'<c r="{_col_letter(c)}2" s="2"/>' for c in range(2, 16)
    ]
    rows_xml.append(f'<row r="2" ht="22" customHeight="1">{"".join(r2_cells)}</row>')

    # Row 3: KPI Summary Strip
    r3_cells = []
    for c_start, c_end, k_text, k_style in kpi_cells:
        merges.append(f'{_col_letter(c_start)}3:{_col_letter(c_end)}3')
        r3_cells.append(_cell_inline_str(c_start, 3, k_text, k_style))
        for c in range(c_start + 1, c_end + 1):
            r3_cells.append(f'<c r="{_col_letter(c)}3" s="{k_style}"/>')
    rows_xml.append(f'<row r="3" ht="24" customHeight="1">{"".join(r3_cells)}</row>')

    # Row 4: Clean Spacer
    rows_xml.append('<row r="4" ht="8" customHeight="1"/>')

    # Row 5: Styled Table Header
    center_cols = {1, 2, 4, 5, 7, 8, 13}
    r5_cells = [
        _cell_inline_str(i, 5, h, 8 if i in center_cols else 9)
        for i, h in enumerate(headers, start=1)
    ]
    rows_xml.append(f'<row r="5" ht="28" customHeight="1">{"".join(r5_cells)}</row>')

    # Row 6+: Alert Data Rows
    last_data_row = 5
    if not rows_data:
        merges.append('A6:O6')
        r6_cells = [_cell_inline_str(1, 6, empty_text, 24)] + [
            f'<c r="{_col_letter(c)}6" s="24"/>' for c in range(2, 16)
        ]
        rows_xml.append(f'<row r="6" ht="30" customHeight="1">{"".join(r6_cells)}</row>')
        last_data_row = 6
    else:
        for idx, r in enumerate(rows_data):
            row_num = 6 + idx
            last_data_row = row_num
            is_odd = (idx % 2 == 1)

            st_center = 11 if is_odd else 10
            st_left = 13 if is_odd else 12
            st_bold = 15 if is_odd else 14
            st_mono = 17 if is_odd else 16
            st_mono_em = 19 if is_odd else 18

            sev_raw = (r.get('severity') or '-').strip()
            sev_low = sev_raw.lower()
            if 'kritis' in sev_low or 'critical' in sev_low:
                st_sev = 20
            elif 'tinggi' in sev_low or 'high' in sev_low:
                st_sev = 21
            else:
                st_sev = 22

            stat_raw = (r.get('status') or 'Terdeteksi').strip()
            stat_low = stat_raw.lower()
            if any(k in stat_low for k in ('diblokir', 'ditangani', 'blocked', 'resolved')):
                st_stat = 23
            elif 'false' in stat_low:
                st_stat = 22
            else:
                st_stat = 20

            vals = [
                (_safe_excel_text(r.get('website')), st_left),
                (_safe_excel_text(r.get('date_str')), st_center),
                (_safe_excel_text(r.get('time_str')), st_center),
                (_safe_excel_text(r.get('attack_type')), st_bold),
                (_safe_excel_text(sev_raw), st_sev),
                (_safe_excel_text(stat_raw), st_stat),
                (_safe_excel_text(r.get('source_ip')), st_mono),
                (_safe_excel_text(r.get('endpoint')), st_mono_em),
                (_safe_excel_text(r.get('payload')), st_mono),
                (_safe_excel_text(r.get('pattern')), st_left),
                (_safe_excel_text(r.get('confidence_str')), st_center),
                (_safe_excel_text(r.get('detector')), st_left),
                (_safe_excel_text(r.get('notes')), st_left),
            ]

            # Estimate needed row height from longest wrapped text
            max_lines = 1
            for ci, (txt, _) in enumerate(vals, start=3):
                col_w = max(col_widths[ci - 1] - 3, 10)
                explicit_lines = txt.splitlines() or ['']
                est = sum(max(1, math.ceil(len(ln) / col_w)) for ln in explicit_lines)
                if est > max_lines:
                    max_lines = est
            row_ht = min(max(24, max_lines * 15 + 8), 110)

            cells = [
                _cell_num(1, row_num, int(r.get('no', idx + 1)), st_center),
                _cell_num(2, row_num, int(r.get('alert_id', 0)), st_center),
            ]
            for ci, (txt, st) in enumerate(vals, start=3):
                cells.append(_cell_inline_str(ci, row_num, txt, st))

            rows_xml.append(f'<row r="{row_num}" ht="{row_ht}" customHeight="1">{"".join(cells)}</row>')

    merges_xml = '<mergeCells count="{}">{}</mergeCells>'.format(
        len(merges),
        ''.join(f'<mergeCell ref="{m}"/>' for m in merges)
    )

    sheet_xml = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>
  <dimension ref="A1:O{last_data_row}"/>
  <sheetViews>
    <sheetView tabSelected="1" workbookViewId="0">
      <pane ySplit="5" topLeftCell="A6" activePane="bottomLeft" state="frozen"/>
      <selection pane="bottomLeft" activeCell="A6" sqref="A6"/>
    </sheetView>
  </sheetViews>
  <sheetFormatPr defaultRowHeight="20"/>
  {cols_xml}
  <sheetData>
    {"".join(rows_xml)}
  </sheetData>
  <autoFilter ref="A5:O{last_data_row}"/>
  {merges_xml}
  <pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>
  <pageSetup orientation="landscape" fitToWidth="1" fitToHeight="0"/>
</worksheet>'''

    content_types_xml = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
</Types>'''

    root_rels_xml = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>'''

    workbook_xml = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="{xml_escape(sheet_name)}" sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>'''

    workbook_rels_xml = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>'''

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr('[Content_Types].xml', content_types_xml)
        zf.writestr('_rels/.rels', root_rels_xml)
        zf.writestr('xl/workbook.xml', workbook_xml)
        zf.writestr('xl/_rels/workbook.xml.rels', workbook_rels_xml)
        zf.writestr('xl/styles.xml', _build_styles_xml())
        zf.writestr('xl/worksheets/sheet1.xml', sheet_xml)

    return buf.getvalue()
