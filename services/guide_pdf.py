"""
Verix Multi-Tier NIDS & WAF - Dynamic Setup Guide PDF Generator (Zero Dependencies).

Generates detailed, step-by-step A4 PDF installation manuals for each protection tab:
  1. worker  : Cloudflare Worker Edge Connector (Zero-Code-Touch)
  2. gateway : WAF Gateway (Reverse Proxy Verix & Full Custom Domain VPS)
  3. agent   : PHP Agent Sensor (Host-Based Monitoring cPanel / Laravel / WordPress)

Uses pure Python stdlib (zlib + PDF 1.4 Type1 WinAnsi Base-14 fonts) so it runs
reliably on any environment (local Windows or Linux VPS) with zero external libraries.
"""

from __future__ import annotations

import datetime
import re
import urllib.parse
import zlib
from typing import Dict, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# Color Palette (RGB floats 0.0 - 1.0)
# ---------------------------------------------------------------------------
def _hex_rgb(code: str) -> Tuple[float, float, float]:
    h = code.lstrip("#")
    return (int(h[0:2], 16) / 255.0, int(h[2:4], 16) / 255.0, int(h[4:6], 16) / 255.0)


C_EMERALD      = _hex_rgb("#047857")
C_EMERALD_DARK = _hex_rgb("#064E3B")
C_EMERALD_SOFT = _hex_rgb("#ECFDF5")
C_EMERALD_BD   = _hex_rgb("#A7F3D0")

C_TEAL         = _hex_rgb("#059669")
C_VIOLET       = _hex_rgb("#6D28D9")
C_VIOLET_DARK  = _hex_rgb("#4C1D95")
C_VIOLET_SOFT  = _hex_rgb("#F5F3FF")
C_VIOLET_BD    = _hex_rgb("#DDD6FE")

C_AMBER        = _hex_rgb("#B45309")
C_AMBER_SOFT   = _hex_rgb("#FFFBEB")
C_AMBER_BD     = _hex_rgb("#FDE68A")

C_RED          = _hex_rgb("#B91C1C")
C_RED_SOFT     = _hex_rgb("#FEF2F2")
C_RED_BD       = _hex_rgb("#FECACA")

C_INK          = _hex_rgb("#0C1A16")
C_MUTED        = _hex_rgb("#3F554E")
C_DIM          = _hex_rgb("#6B827A")
C_LINE         = _hex_rgb("#D5E3DD")
C_SURFACE      = _hex_rgb("#F7FAF8")
C_WHITE        = (1.0, 1.0, 1.0)
C_CODE_BG      = _hex_rgb("#0F1F1A")
C_CODE_HDR     = _hex_rgb("#183129")
C_CODE_TEXT    = _hex_rgb("#D1FAE5")
C_CODE_DIM     = _hex_rgb("#86EFAC")


# ---------------------------------------------------------------------------
# Accurate Font Width Estimation (AFM-based widths in 1/1000 em)
# ---------------------------------------------------------------------------
_HELV_WIDTHS: Dict[str, int] = {
    " ": 278, "!": 278, '"': 355, "#": 556, "$": 556, "%": 889, "&": 667, "'": 191,
    "(": 333, ")": 333, "*": 389, "+": 584, ",": 278, "-": 333, ".": 278, "/": 278,
    "0": 556, "1": 556, "2": 556, "3": 556, "4": 556, "5": 556, "6": 556, "7": 556,
    "8": 556, "9": 556, ":": 278, ";": 278, "<": 584, "=": 584, ">": 584, "?": 556,
    "@": 1015,
    "A": 667, "B": 667, "C": 722, "D": 722, "E": 667, "F": 611, "G": 778, "H": 722,
    "I": 278, "J": 500, "K": 667, "L": 556, "M": 833, "N": 722, "O": 778, "P": 667,
    "Q": 778, "R": 722, "S": 667, "T": 611, "U": 722, "V": 667, "W": 944, "X": 667,
    "Y": 667, "Z": 611,
    "[": 278, "\\": 278, "]": 278, "^": 469, "_": 556, "`": 333,
    "a": 556, "b": 556, "c": 500, "d": 556, "e": 556, "f": 278, "g": 556, "h": 556,
    "i": 222, "j": 222, "k": 500, "l": 222, "m": 833, "n": 556, "o": 556, "p": 556,
    "q": 556, "r": 333, "s": 500, "t": 278, "u": 556, "v": 500, "w": 722, "x": 500,
    "y": 500, "z": 500,
    "{": 334, "|": 260, "}": 334, "~": 584,
}


def _sanitize_text(text: str) -> str:
    """Normalize text cleanly into WinAnsi-safe ASCII/Latin-1 (no em/en-dash)."""
    if text is None:
        return ""
    s = str(text)
    replacements = {
        "\u2014": " - ",   # em-dash
        "\u2013": "-",     # en-dash
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2026": "...",
        "\u2192": "->",
        "\u2190": "<-",
        "\u2022": "-",
        "\u2713": "[OK]",
        "\u2714": "[OK]",
        "\u2717": "[X]",
        "\u00a0": " ",
        "\r\n": "\n",
        "\r": "\n",
    }
    for k, v in replacements.items():
        s = s.replace(k, v)
    out_chars = []
    for ch in s:
        code = ord(ch)
        if ch in ("\n", "\t") or (32 <= code <= 126) or (160 <= code <= 255):
            out_chars.append(ch)
        else:
            out_chars.append(" ")
    return "".join(out_chars)


def _pdf_escape(text: str) -> str:
    s = _sanitize_text(text)
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _measure_text(text: str, font_id: str, size: float) -> float:
    s = _sanitize_text(text)
    if font_id in ("F4", "F5"):
        return len(s) * 600.0 * size / 1000.0
    scale = 1.10 if font_id == "F2" else 1.0
    total = 0.0
    for ch in s:
        total += _HELV_WIDTHS.get(ch, 556)
    return total * scale * size / 1000.0


def _wrap_text(text: str, font_id: str, size: float, max_width: float) -> List[str]:
    """Word-wrap text accurately to fit max_width, breaking long tokens (URLs/keys) cleanly."""
    clean = _sanitize_text(text)
    lines: List[str] = []
    for raw_para in clean.split("\n"):
        if not raw_para.strip():
            lines.append("")
            continue
        words = raw_para.split(" ")
        cur = ""
        for word in words:
            candidate = word if not cur else f"{cur} {word}"
            if _measure_text(candidate, font_id, size) <= max_width:
                cur = candidate
            else:
                if cur:
                    lines.append(cur)
                    cur = ""
                # If single word itself exceeds max_width, split character-by-character
                if _measure_text(word, font_id, size) <= max_width:
                    cur = word
                else:
                    chunk = ""
                    for ch in word:
                        if _measure_text(chunk + ch, font_id, size) <= max_width:
                            chunk += ch
                        else:
                            if chunk:
                                lines.append(chunk)
                            chunk = ch
                    cur = chunk
        if cur:
            lines.append(cur)
    return lines or [""]


def _wrap_code_lines(code: str, size: float, max_width: float) -> List[str]:
    """Wrap monospace code preserving indentation."""
    clean = _sanitize_text(code).replace("\t", "    ")
    max_chars = max(20, int(max_width / (0.60 * size)))
    result: List[str] = []
    for raw_line in clean.split("\n"):
        if len(raw_line) <= max_chars:
            result.append(raw_line)
        else:
            indent_len = len(raw_line) - len(raw_line.lstrip(" "))
            cont_prefix = " " * min(indent_len + 2, 10)
            rem = raw_line
            first = True
            while len(rem) > max_chars:
                limit = max_chars if first else (max_chars - len(cont_prefix))
                cut = rem.rfind(" ", 0, limit)
                if cut < int(limit * 0.45):
                    cut = limit
                chunk = rem[:cut]
                result.append(chunk if first else cont_prefix + chunk.lstrip(" "))
                rem = rem[cut:].lstrip(" ") if cut < len(rem) and rem[cut] == " " else rem[cut:]
                first = False
            if rem:
                result.append(rem if first else cont_prefix + rem)
    return result


# ---------------------------------------------------------------------------
# Pure-Python PDF Document Composer (A4 Portrait)
# ---------------------------------------------------------------------------
class _GuidePDFComposer:
    PAGE_W = 595.28
    PAGE_H = 841.89
    MARGIN_L = 44.0
    MARGIN_R = 44.0
    MARGIN_T = 56.0
    MARGIN_B = 52.0

    def __init__(self, doc_title: str, short_header: str, accent: Tuple[float, float, float],
                 accent_dark: Tuple[float, float, float], accent_soft: Tuple[float, float, float],
                 accent_bd: Tuple[float, float, float]):
        self.doc_title = _sanitize_text(doc_title)
        self.short_header = _sanitize_text(short_header)
        self.accent = accent
        self.accent_dark = accent_dark
        self.accent_soft = accent_soft
        self.accent_bd = accent_bd

        self.content_w = self.PAGE_W - self.MARGIN_L - self.MARGIN_R
        self.pages: List[List[str]] = []
        self.cur: List[str] = []
        self.y = self.PAGE_H - self.MARGIN_T
        self._new_page(is_first=True)

    # -- Low-level PDF drawing helpers --
    def _rgb_fill(self, rgb: Tuple[float, float, float]) -> str:
        return f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} rg"

    def _rgb_stroke(self, rgb: Tuple[float, float, float]) -> str:
        return f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} RG"

    def _rect(self, x: float, y_bottom: float, w: float, h: float,
              fill: Optional[Tuple[float, float, float]] = None,
              stroke: Optional[Tuple[float, float, float]] = None,
              line_width: float = 0.75) -> None:
        ops = ["q"]
        if fill is not None:
            ops.append(self._rgb_fill(fill))
        if stroke is not None:
            ops.append(self._rgb_stroke(stroke))
            ops.append(f"{line_width:.2f} w")
        ops.append(f"{x:.2f} {y_bottom:.2f} {w:.2f} {h:.2f} re")
        if fill is not None and stroke is not None:
            ops.append("B")
        elif fill is not None:
            ops.append("f")
        elif stroke is not None:
            ops.append("S")
        ops.append("Q")
        self.cur.append("\n".join(ops))

    def _line(self, x1: float, y1: float, x2: float, y2: float,
              color: Tuple[float, float, float], width: float = 0.6) -> None:
        self.cur.append(
            f"q {self._rgb_stroke(color)} {width:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S Q"
        )

    def _text(self, x: float, y_baseline: float, text: str, font_id: str = "F1",
              size: float = 9.5, color: Tuple[float, float, float] = C_INK) -> None:
        esc = _pdf_escape(text)
        self.cur.append(
            f"BT {self._rgb_fill(color)} /{font_id} {size:.2f} Tf 1 0 0 1 {x:.2f} {y_baseline:.2f} Tm ({esc}) Tj ET"
        )

    def _text_right(self, x_right: float, y_baseline: float, text: str, font_id: str = "F1",
                    size: float = 9.5, color: Tuple[float, float, float] = C_INK) -> None:
        w = _measure_text(text, font_id, size)
        self._text(x_right - w, y_baseline, text, font_id=font_id, size=size, color=color)

    def _text_center(self, x_center: float, y_baseline: float, text: str, font_id: str = "F1",
                     size: float = 9.5, color: Tuple[float, float, float] = C_INK) -> None:
        w = _measure_text(text, font_id, size)
        self._text(x_center - w / 2.0, y_baseline, text, font_id=font_id, size=size, color=color)

    def _new_page(self, is_first: bool = False) -> None:
        if self.cur:
            self.pages.append(self.cur)
        self.cur = []
        if is_first:
            self.y = self.PAGE_H - 36.0
        else:
            # Running header on pages 2..N
            hdr_y = self.PAGE_H - 32.0
            self._text(self.MARGIN_L, hdr_y, self.short_header, font_id="F2", size=8.0, color=self.accent)
            self._text_right(self.PAGE_W - self.MARGIN_R, hdr_y, "Verix Multi-Tier NIDS & WAF", font_id="F1", size=8.0, color=C_DIM)
            self._line(self.MARGIN_L, hdr_y - 6.0, self.PAGE_W - self.MARGIN_R, hdr_y - 6.0, C_LINE, width=0.6)
            self.y = self.PAGE_H - self.MARGIN_T

    def ensure_space(self, needed: float) -> None:
        if self.y - needed < self.MARGIN_B:
            self._new_page(is_first=False)

    # -- High-level UI / Document components --
    def add_hero_banner(self, badge_text: str, title: str, subtitle: str,
                        meta_rows: Sequence[Tuple[str, str]]) -> None:
        title_lines = _wrap_text(title, "F2", 16.0, self.content_w - 34.0)[:2]
        sub_lines = _wrap_text(subtitle, "F1", 8.9, self.content_w - 34.0)[:2]
        banner_h = 46.0 + len(title_lines) * 19.0 + len(sub_lines) * 12.5 + 14.0
        y_bot = self.y - banner_h
        self._rect(self.MARGIN_L, y_bot, self.content_w, banner_h, fill=self.accent_dark)
        # Left bright accent strip
        self._rect(self.MARGIN_L, y_bot, 6.0, banner_h, fill=self.accent)

        # Pill badge
        px = self.MARGIN_L + 18.0
        py = self.y - 23.0
        badge_w = _measure_text(badge_text, "F2", 7.5) + 14.0
        self._rect(px, py - 4.0, badge_w, 15.0, fill=self.accent)
        self._text(px + 7.0, py + 0.5, badge_text, font_id="F2", size=7.5, color=C_WHITE)

        # Title
        ty = self.y - 46.0
        for ln in title_lines:
            self._text(px, ty, ln, font_id="F2", size=16.0, color=C_WHITE)
            ty -= 19.0

        # Subtitle (all wrapped lines rendered cleanly)
        sy = ty + 2.0
        for ln in sub_lines:
            self._text(px, sy, ln, font_id="F1", size=8.9, color=_hex_rgb("#D1FAE5"))
            sy -= 12.5

        self.y = y_bot - 12.0

        # Metadata card (2-column grid)
        row_pairs = []
        for idx in range(0, len(meta_rows), 2):
            left = meta_rows[idx]
            right = meta_rows[idx + 1] if idx + 1 < len(meta_rows) else None
            row_pairs.append((left, right))

        col_w = (self.content_w - 24.0) / 2.0
        # Pre-calculate heights
        pair_heights = []
        for left, right in row_pairs:
            l_lines = _wrap_text(left[1], "F4", 8.0, col_w - 6.0)
            r_lines = _wrap_text(right[1], "F4", 8.0, col_w - 6.0) if right else []
            n_ln = max(len(l_lines), len(r_lines), 1)
            pair_heights.append((n_ln, l_lines, r_lines))

        card_h = 16.0 + sum(14.0 + n_ln * 10.5 + 6.0 for n_ln, _, _ in pair_heights)
        y_card_bot = self.y - card_h
        self._rect(self.MARGIN_L, y_card_bot, self.content_w, card_h, fill=C_SURFACE, stroke=C_LINE, line_width=0.75)
        self._rect(self.MARGIN_L, y_card_bot + card_h - 3.0, self.content_w, 3.0, fill=self.accent)

        cy = self.y - 16.0
        for (left, right), (n_ln, l_lines, r_lines) in zip(row_pairs, pair_heights):
            lx = self.MARGIN_L + 12.0
            rx = self.MARGIN_L + 12.0 + col_w + 8.0
            self._text(lx, cy, left[0].upper(), font_id="F2", size=7.2, color=C_DIM)
            for i, ln in enumerate(l_lines):
                self._text(lx, cy - 11.5 - i * 10.5, ln, font_id="F4", size=8.0, color=C_INK)
            if right:
                self._text(rx, cy, right[0].upper(), font_id="F2", size=7.2, color=C_DIM)
                for i, ln in enumerate(r_lines):
                    self._text(rx, cy - 11.5 - i * 10.5, ln, font_id="F4", size=8.0, color=C_INK)
            cy -= (14.0 + n_ln * 10.5 + 6.0)

        self.y = y_card_bot - 14.0

    def add_section_heading(self, title: str, keep_space: float = 125.0) -> None:
        self.ensure_space(keep_space)
        self.y -= 6.0
        # Accent bar
        bar_h = 16.0
        self._rect(self.MARGIN_L, self.y - bar_h + 2.0, 4.0, bar_h, fill=self.accent)
        self._text(self.MARGIN_L + 10.0, self.y - 10.5, title, font_id="F2", size=12.0, color=C_INK)
        self._line(self.MARGIN_L, self.y - 18.0, self.PAGE_W - self.MARGIN_R, self.y - 18.0, C_LINE, width=0.6)
        self.y -= 28.0

    def add_sub_heading(self, title: str) -> None:
        self.ensure_space(30.0)
        self.y -= 4.0
        self._text(self.MARGIN_L, self.y - 9.0, title, font_id="F2", size=10.2, color=self.accent_dark)
        self.y -= 18.0

    def add_para(self, text: str, indent: float = 0.0, size: float = 9.3,
                 color: Tuple[float, float, float] = C_MUTED, bold: bool = False,
                 space_after: float = 6.0) -> None:
        fid = "F2" if bold else "F1"
        lh = size * 1.42
        lines = _wrap_text(text, fid, size, self.content_w - indent)
        for ln in lines:
            self.ensure_space(lh + 2.0)
            if ln:
                self._text(self.MARGIN_L + indent, self.y - size, ln, font_id=fid, size=size, color=color)
            self.y -= lh
        self.y -= space_after

    def add_bullet(self, lead_bold: str, body: str, indent: float = 10.0,
                   marker: str = "-") -> None:
        size = 9.2
        lh = size * 1.40
        full_text = f"{lead_bold}{body}"
        text_x = self.MARGIN_L + indent + 11.0
        max_w = self.content_w - indent - 11.0
        lines = _wrap_text(full_text, "F1", size, max_w)
        self.ensure_space(lh * min(len(lines), 2) + 4.0)

        for idx, ln in enumerate(lines):
            self.ensure_space(lh + 2.0)
            baseline = self.y - size
            if idx == 0:
                if marker == "[ ]":
                    self._rect(self.MARGIN_L + indent, baseline - 1.0, 7.5, 7.5,
                               fill=C_WHITE, stroke=self.accent, line_width=0.9)
                else:
                    self._rect(self.MARGIN_L + indent + 2.0, baseline + 2.2, 3.8, 3.8, fill=self.accent)
                # Render bold lead-in on first line if it fits cleanly
                if lead_bold and ln.startswith(_sanitize_text(lead_bold)):
                    sb = _sanitize_text(lead_bold).rstrip()
                    rest = ln[len(_sanitize_text(lead_bold)):].lstrip()
                    self._text(text_x, baseline, sb, font_id="F2", size=size, color=C_INK)
                    w_b = _measure_text(sb, "F2", size)
                    if rest:
                        self._text(text_x + w_b + 3.2, baseline, rest, font_id="F1", size=size, color=C_MUTED)
                else:
                    self._text(text_x, baseline, ln, font_id="F1", size=size, color=C_MUTED)
            else:
                self._text(text_x, baseline, ln, font_id="F1", size=size, color=C_MUTED)
            self.y -= lh
        self.y -= 2.5

    def add_step_header(self, step_num: int, title: str, subtitle: str = "") -> None:
        needed = 112.0 if subtitle else 96.0
        self.ensure_space(needed)
        self.y -= 4.0
        bx = self.MARGIN_L
        by = self.y - 18.0
        # Step number badge
        self._rect(bx, by, 20.0, 20.0, fill=self.accent)
        self._text_center(bx + 10.0, by + 6.5, str(step_num), font_id="F2", size=10.0, color=C_WHITE)
        # Step title
        title_lines = _wrap_text(title, "F2", 10.5, self.content_w - 28.0)
        ty = by + 6.5
        for i, ln in enumerate(title_lines):
            self._text(bx + 28.0, ty - i * 13.5, ln, font_id="F2", size=10.5, color=C_INK)
        extra_h = max(0, len(title_lines) - 1) * 13.5
        self.y = by - 5.0 - extra_h
        if subtitle:
            self.add_para(subtitle, indent=28.0, size=8.8, color=C_DIM, space_after=4.0)

    def add_callout(self, title: str, body: str, kind: str = "info", indent: float = 0.0) -> None:
        styles = {
            "info":    (self.accent, self.accent_soft, self.accent_bd),
            "warning": (C_AMBER, C_AMBER_SOFT, C_AMBER_BD),
            "danger":  (C_RED, C_RED_SOFT, C_RED_BD),
            "violet":  (C_VIOLET, C_VIOLET_SOFT, C_VIOLET_BD),
        }
        fg, bg, bd = styles.get(kind, styles["info"])
        box_w = self.content_w - indent
        inner_w = box_w - 24.0
        body_lines = _wrap_text(body, "F1", 8.9, inner_w)
        box_h = 14.0 + 13.0 + len(body_lines) * 12.6 + 6.0
        self.ensure_space(box_h + 6.0)

        x = self.MARGIN_L + indent
        y_bot = self.y - box_h
        self._rect(x, y_bot, box_w, box_h, fill=bg, stroke=bd, line_width=0.75)
        self._rect(x, y_bot, 3.5, box_h, fill=fg)
        self._text(x + 12.0, self.y - 16.0, title, font_id="F2", size=9.2, color=fg)
        cy = self.y - 29.5
        for ln in body_lines:
            self._text(x + 12.0, cy, ln, font_id="F1", size=8.9, color=C_INK)
            cy -= 12.6
        self.y = y_bot - 9.0

    def add_code_block(self, code: str, label: str = "", indent: float = 0.0) -> None:
        box_w = self.content_w - indent
        code_size = 8.0
        lh = 11.4
        lines = _wrap_code_lines(code, code_size, box_w - 20.0)
        hdr_h = 18.0 if label else 0.0
        pad_v = 10.0

        # Split large code blocks gracefully across pages without ever crossing MARGIN_B
        idx = 0
        part = 0
        while idx < len(lines):
            rem_count = len(lines) - idx
            avail = self.y - self.MARGIN_B - hdr_h - pad_v * 2 - 4.0
            fit = int(avail // lh)
            min_needed = rem_count if rem_count <= 5 else 4
            if fit < min_needed:
                self._new_page(is_first=False)
                avail = self.y - self.MARGIN_B - hdr_h - pad_v * 2 - 4.0
                fit = max(1, int(avail // lh))
            chunk = lines[idx:idx + fit]
            idx += len(chunk)
            part += 1

            block_h = hdr_h + pad_v * 2 + len(chunk) * lh
            x = self.MARGIN_L + indent
            y_bot = self.y - block_h
            self._rect(x, y_bot, box_w, block_h, fill=C_CODE_BG, stroke=_hex_rgb("#1E3A30"), line_width=0.75)
            if label:
                lbl_txt = label if part == 1 else f"{label} (lanjutan)"
                self._rect(x, self.y - hdr_h, box_w, hdr_h, fill=C_CODE_HDR)
                self._text(x + 10.0, self.y - 12.0, lbl_txt, font_id="F5", size=7.6, color=C_CODE_DIM)
            cy = self.y - hdr_h - pad_v - code_size + 1.0
            for ln in chunk:
                self._text(x + 10.0, cy, ln, font_id="F4", size=code_size, color=C_CODE_TEXT)
                cy -= lh
            self.y = y_bot - 9.0
            if idx < len(lines):
                self._new_page(is_first=False)

    def add_kv_box(self, title: str, items: Sequence[Tuple[str, str]], indent: float = 0.0) -> None:
        box_w = self.content_w - indent
        key_w = 128.0
        val_w = box_w - key_w - 28.0
        wrapped = [(k, _wrap_text(v, "F5", 8.5, val_w)) for k, v in items]
        rows_h = sum(max(len(vl), 1) * 12.2 + 4.0 for _, vl in wrapped)
        box_h = 24.0 + rows_h + 6.0
        self.ensure_space(box_h + 6.0)

        x = self.MARGIN_L + indent
        y_bot = self.y - box_h
        self._rect(x, y_bot, box_w, box_h, fill=C_WHITE, stroke=self.accent_bd, line_width=0.9)
        self._rect(x, self.y - 20.0, box_w, 20.0, fill=self.accent_soft)
        self._text(x + 10.0, self.y - 13.5, title, font_id="F2", size=8.6, color=self.accent_dark)

        cy = self.y - 33.0
        for k, vl in wrapped:
            self._text(x + 10.0, cy, k, font_id="F2", size=8.4, color=C_MUTED)
            for i, ln in enumerate(vl):
                self._text(x + 10.0 + key_w, cy - i * 12.2, ln, font_id="F5", size=8.5, color=self.accent_dark)
            cy -= (max(len(vl), 1) * 12.2 + 4.0)

        self.y = y_bot - 9.0

    def add_table(self, headers: Sequence[str], rows: Sequence[Sequence[str]],
                  col_ratios: Sequence[float], indent: float = 0.0) -> None:
        table_w = self.content_w - indent
        col_ws = [table_w * r for r in col_ratios]
        pad_x = 7.0
        pad_y = 6.0
        h_size = 8.4
        c_size = 8.3
        lh = 11.4

        # Precompute row heights so header NEVER sits orphaned without at least row 1
        pre_rows = []
        for row in rows:
            c_wrapped = [
                _wrap_text(cell, "F2" if j == 0 else "F1", c_size, w - pad_x * 2)
                for j, (cell, w) in enumerate(zip(row, col_ws))
            ]
            max_ln = max(len(x) for x in c_wrapped)
            pre_rows.append((c_wrapped, max_ln * lh + pad_y * 2))

        first_row_h = pre_rows[0][1] if pre_rows else 24.0

        def _draw_header(min_next_row_h: float = 24.0) -> None:
            h_wrapped = [_wrap_text(h, "F2", h_size, w - pad_x * 2) for h, w in zip(headers, col_ws)]
            h_lines = max(len(x) for x in h_wrapped)
            row_h = h_lines * lh + pad_y * 2
            self.ensure_space(row_h + min_next_row_h + 4.0)
            x = self.MARGIN_L + indent
            y_bot = self.y - row_h
            self._rect(x, y_bot, table_w, row_h, fill=self.accent_dark, stroke=self.accent_dark, line_width=0.6)
            cx = x
            for w, lines in zip(col_ws, h_wrapped):
                ty = self.y - pad_y - h_size + 1.0
                for ln in lines:
                    self._text(cx + pad_x, ty, ln, font_id="F2", size=h_size, color=C_WHITE)
                    ty -= lh
                cx += w
            self.y = y_bot

        _draw_header(first_row_h)

        for r_idx, (c_wrapped, row_h) in enumerate(pre_rows):
            if self.y - row_h < self.MARGIN_B:
                self._new_page(is_first=False)
                _draw_header(row_h)

            x = self.MARGIN_L + indent
            y_bot = self.y - row_h
            bg = C_WHITE if r_idx % 2 == 0 else C_SURFACE
            self._rect(x, y_bot, table_w, row_h, fill=bg, stroke=C_LINE, line_width=0.55)
            cx = x
            for j, (w, lines) in enumerate(zip(col_ws, c_wrapped)):
                if j > 0:
                    self._line(cx, y_bot, cx, self.y, C_LINE, width=0.45)
                ty = self.y - pad_y - c_size + 1.0
                fid = "F2" if j == 0 else "F1"
                col = C_INK if j == 0 else C_MUTED
                for ln in lines:
                    self._text(cx + pad_x, ty, ln, font_id=fid, size=c_size, color=col)
                    ty -= lh
                cx += w
            self.y = y_bot

        self.y -= 10.0

    # -- Finalize PDF binary --
    def build(self) -> bytes:
        if self.cur:
            self.pages.append(self.cur)
            self.cur = []

        total_pages = len(self.pages)
        # Stamp consistent footers with "Halaman X dari Y" on every page
        for p_idx, ops in enumerate(self.pages, start=1):
            fy = 26.0
            footer_ops = [
                f"q {self._rgb_stroke(C_LINE)} 0.60 w {self.MARGIN_L:.2f} {fy + 12.0:.2f} m {self.PAGE_W - self.MARGIN_R:.2f} {fy + 12.0:.2f} l S Q",
                f"BT {self._rgb_fill(C_DIM)} /F1 8.00 Tf 1 0 0 1 {self.MARGIN_L:.2f} {fy:.2f} Tm ({_pdf_escape('Panduan Resmi Verix NIDS & WAF - Kelompok 10')}) Tj ET",
            ]
            pg_lbl = f"Halaman {p_idx} dari {total_pages}"
            pg_w = _measure_text(pg_lbl, "F2", 8.0)
            footer_ops.append(
                f"BT {self._rgb_fill(self.accent)} /F2 8.00 Tf 1 0 0 1 {self.PAGE_W - self.MARGIN_R - pg_w:.2f} {fy:.2f} Tm ({_pdf_escape(pg_lbl)}) Tj ET"
            )
            ops.extend(footer_ops)

        # Assemble PDF 1.4 objects
        objects: List[bytes] = []

        def add_obj(data: bytes) -> int:
            objects.append(data)
            return len(objects)

        # 1: Catalog, 2: Pages (placeholders updated after page objects are added)
        add_obj(b"")  # id 1
        add_obj(b"")  # id 2

        # Base-14 Fonts (ids 3..7)
        font_defs = [
            ("F1", "Helvetica"),
            ("F2", "Helvetica-Bold"),
            ("F3", "Helvetica-Oblique"),
            ("F4", "Courier"),
            ("F5", "Courier-Bold"),
        ]
        font_ids: Dict[str, int] = {}
        for fid, base_font in font_defs:
            font_ids[fid] = add_obj(
                f"<< /Type /Font /Subtype /Type1 /BaseFont /{base_font} /Encoding /WinAnsiEncoding >>".encode("ascii")
            )

        font_res = " ".join(f"/{fid} {obj_id} 0 R" for fid, obj_id in font_ids.items())
        page_ids: List[int] = []
        for ops in self.pages:
            stream_raw = "\n".join(ops).encode("latin-1", errors="replace")
            stream_gz = zlib.compress(stream_raw, level=6)
            content_id = add_obj(
                f"<< /Length {len(stream_gz)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + stream_gz
                + b"\nendstream"
            )
            page_id = add_obj(
                (
                    f"<< /Type /Page /Parent 2 0 R "
                    f"/MediaBox [0 0 {self.PAGE_W:.2f} {self.PAGE_H:.2f}] "
                    f"/Resources << /Font << {font_res} >> >> "
                    f"/Contents {content_id} 0 R >>"
                ).encode("ascii")
            )
            page_ids.append(page_id)

        kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objects[1] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_ids)} >>".encode("ascii")

        info_id = add_obj(
            (
                f"<< /Title ({_pdf_escape(self.doc_title)}) "
                f"/Author (Verix Multi-Tier NIDS & WAF) "
                f"/Subject (Panduan Pemasangan Metode Proteksi Verix) "
                f"/Creator (Verix Guide PDF Engine) >>"
            ).encode("latin-1", errors="replace")
        )

        # Write cross-reference table
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for idx, obj_bytes in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(obj_bytes)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info {info_id} 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


# ---------------------------------------------------------------------------
# Helpers for Website Metadata
# ---------------------------------------------------------------------------
def _slugify(name: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "_", _sanitize_text(name or "website")).strip("_")
    return (s or "website")[:40]


def _extract_host(target_url: str) -> str:
    parsed = urllib.parse.urlparse(target_url or "")
    return parsed.hostname or "domain-anda.com"


def _now_wib_str() -> str:
    wib = datetime.datetime.utcnow() + datetime.timedelta(hours=7)
    return wib.strftime("%d/%m/%Y %H:%M WIB")


# ---------------------------------------------------------------------------
# GUIDE 1: CLOUDFLARE WORKER EDGE CONNECTOR
# ---------------------------------------------------------------------------
def _build_worker_guide(site, host_url: str, worker_mode: str = "block") -> Tuple[bytes, str]:
    target_host = _extract_host(site.target_url)
    host_clean = host_url.rstrip("/")
    ingest_url = f"{host_clean}/api/ingest"
    worker_name = f"verix-waf-{site.id}"
    mode_label = "Monitor Pasif (0ms Delay)" if worker_mode == "monitor" else "Blokir Aktif (HTTP 403 / 429)"

    pdf = _GuidePDFComposer(
        doc_title=f"Panduan Pemasangan Cloudflare Worker - {site.name}",
        short_header="PANDUAN METODE 1: CLOUDFLARE WORKER EDGE CONNECTOR",
        accent=C_EMERALD,
        accent_dark=C_EMERALD_DARK,
        accent_soft=C_EMERALD_SOFT,
        accent_bd=C_EMERALD_BD,
    )

    pdf.add_hero_banner(
        badge_text="METODE PROTEKSI 1 (DIREKOMENDASIKAN) - ZERO-CODE-TOUCH",
        title="Panduan Pemasangan Cloudflare Worker Edge WAF",
        subtitle="Tata cara lengkap step-by-step mengaktifkan proteksi Verix AI langsung di Cloudflare Edge pada domain asli.",
        meta_rows=[
            ("Nama Website Target", site.name),
            ("URL Target Asli", site.target_url),
            ("Domain / Host Route", f"{target_host}/*"),
            ("Nama Worker Disarankan", worker_name),
            ("Mode Operasi Worker", mode_label),
            ("Tanggal Dokumen", _now_wib_str()),
        ],
    )

    # Section 1: Ringkasan & Cara Kerja
    pdf.add_section_heading("1. Ringkasan Arsitektur & Keunggulan Metode Ini")
    pdf.add_para(
        "Cloudflare Worker Edge Connector adalah metode proteksi paling cepat, paling aman, dan paling "
        "direkomendasikan untuk website produksi. Anda tidak perlu mengubah satu baris pun kode aplikasi, "
        "tidak perlu memindahkan hosting (Vercel, cPanel, VPS, Shared Hosting), dan tidak perlu membuka akses SSH."
    )
    pdf.add_bullet("Domain Asli Tetap Utuh: ", f"Pengunjung tetap mengakses {site.target_url} seperti biasa tanpa pindah ke URL proxy.")
    pdf.add_bullet("Pemblokiran Nyata di Edge: ", "Serangan SQL Injection, XSS, LDAP/XPath Injection, dan DDoS langsung dicegat dengan halaman blokir HTTP 403 / 429 di Cloudflare Edge sebelum menyentuh server origin Anda.")
    pdf.add_bullet("Bypass Aset Statis 0ms: ", "Permintaan file .css, .js, gambar (.png/.jpg/.webp/.svg), font (.woff2), dan .pdf dilewatkan langsung tanpa beban inspeksi AI.")
    pdf.add_bullet("Keamanan Fail-Open (1.800 ms): ", "Jika server Verix sedang maintenance atau lambat lebih dari 1,8 detik, Worker otomatis meloloskan pengunjung agar website target tidak pernah down.")
    pdf.add_bullet("Gratis di Cloudflare Free Plan: ", "Cloudflare Workers menyediakan kuota gratis 100.000 permintaan per hari (cukup untuk mayoritas website bisnis, akademik, maupun portal publik).")

    # Comparison table of worker modes
    pdf.add_sub_heading("Perbandingan Mode Operasi Cloudflare Worker")
    pdf.add_table(
        headers=["Aspek", "Mode Blokir Aktif (block)", "Mode Monitor Pasif (monitor)"],
        rows=[
            ["Aksi terhadap Serangan", "Memblokir langsung di Edge dengan kartu HTTP 403 (Web Attack) atau HTTP 429 (DDoS).", "Hanya mencatat alert ke Dashboard SOC & Telegram tanpa memblokir pengunjung."],
            ["Latensi Tambahan", "Sangat rendah (~0,6 ms di sisi server Verix saat cache aktif), timeout fail-open 1,8 detik.", "0 ms delay (inspeksi dikirim di background lewat ctx.waitUntil)."],
            ["Kontrol Tombol LIVE", "Jika tombol LIVE di Verix diubah ke OFF, Worker otomatis melewatkan trafik (Bypass).", "Jika tombol LIVE diubah ke OFF, pencatatan alert dihentikan sementara."],
            ["Rekomendasi Penggunaan", "Direkomendasikan untuk proteksi produksi penuh & demo blokir WAF.", "Cocok untuk fase uji coba awal / audit trafik tanpa risiko pemblokiran."],
        ],
        col_ratios=[0.24, 0.39, 0.37],
    )

    # Section 2: Prasyarat
    pdf.add_section_heading("2. Prasyarat Sebelum Memulai")
    pdf.add_bullet("Akun Cloudflare Aktif: ", f"Domain {target_host} sudah terdaftar dan nameserver-nya dikelola oleh Cloudflare DNS.", marker="[ ]")
    pdf.add_bullet("Akses Dashboard Verix: ", f"Anda sudah login di {host_clean} dan membuka menu Metode Proteksi pada website {site.name}.", marker="[ ]")
    pdf.add_bullet("Status Website Asli Online: ", f"Pastikan {site.target_url} dapat dibuka normal di browser sebelum memasang Worker.", marker="[ ]")

    # Section 3: Step-by-step
    pdf.add_section_heading("3. Langkah Pemasangan Step-by-Step di Cloudflare")

    pdf.add_step_header(
        1,
        "Salin atau Unduh Script Worker dari Dashboard Verix",
        "Script sudah otomatis diisi API Key unik dan URL Server Verix milik website Anda."
    )
    pdf.add_bullet("1a. ", f"Buka halaman Metode Proteksi -> Tab 1. Cloudflare Worker untuk website {site.name}.", indent=28.0)
    pdf.add_bullet("1b. ", "Pilih mode kerja script: klik 'Blokir Aktif (HTTP 403 / 429)' (direkomendasikan) atau 'Monitor Pasif'.", indent=28.0)
    pdf.add_bullet("1c. ", "Klik tombol 'Salin Script Worker' (atau klik 'Unduh .js' untuk menyimpan file verix-worker-site-" + str(site.id) + ".js sebagai cadangan).", indent=28.0)
    pdf.add_kv_box(
        "Parameter Otomatis yang Tertanam di Dalam Script Worker Anda",
        [
            ("VERIX_ENDPOINT", ingest_url),
            ("VERIX_API_KEY", site.api_key),
            ("VERIX_MODE", worker_mode if worker_mode in ("block", "monitor") else "block"),
            ("VERIX_TIMEOUT_MS", "1800 (Fail-Open otomatis setelah 1,8 detik)"),
        ],
        indent=28.0,
    )

    pdf.add_step_header(
        2,
        "Buat Worker Baru di Cloudflare Dashboard",
        "Estimasi waktu: 30 detik di panel Compute (Workers) Cloudflare."
    )
    pdf.add_bullet("2a. ", "Login ke https://dash.cloudflare.com dengan akun yang mengelola domain Anda.", indent=28.0)
    pdf.add_bullet("2b. ", "Pada menu sebelah kiri (level akun), klik Compute (Workers) -> Workers & Pages.", indent=28.0)
    pdf.add_bullet("2c. ", "Klik tombol biru 'Create' (atau 'Create application'), lalu pilih tab 'Workers' dan klik 'Start with Hello World!' / 'Create Worker'.", indent=28.0)
    pdf.add_bullet("2d. ", f"Ubah nama Worker menjadi '{worker_name}' agar mudah dikenali, lalu klik tombol 'Deploy' di pojok kanan bawah.", indent=28.0)

    pdf.add_step_header(
        3,
        "Ganti Kode Default dengan Script Verix & Deploy",
        "Pastikan seluruh kode Hello World bawaan dihapus total sebelum menempelkan kode Verix."
    )
    pdf.add_bullet("3a. ", "Setelah deploy awal selesai, klik tombol 'Edit code' di halaman detail Worker.", indent=28.0)
    pdf.add_bullet("3b. ", "Pada editor kode di sisi kiri (file worker.js), tekan Ctrl+A lalu Delete untuk menghapus kode bawaan.", indent=28.0)
    pdf.add_bullet("3c. ", "Tekan Ctrl+V untuk menempelkan (paste) seluruh script Cloudflare Worker dari Langkah 1.", indent=28.0)
    pdf.add_bullet("3d. ", "Pastikan baris atas script menampilkan VERIX_ENDPOINT dan VERIX_API_KEY Anda dengan benar (tidak ada tanda __VERIX_... yang tersisa).", indent=28.0)
    pdf.add_bullet("3e. ", "Klik tombol 'Deploy' (atau 'Save and deploy') di pojok kanan atas dan tunggu notifikasi sukses.", indent=28.0)

    pdf.add_step_header(
        4,
        "Hubungkan Worker ke Domain Target melalui Workers Routes",
        "Langkah ini mengarahkan seluruh trafik domain Anda agar melewati pemeriksaan Worker."
    )
    pdf.add_bullet("4a. ", f"Kembali ke beranda Cloudflare -> klik nama domain induk Anda (yang menaungi {target_host}).", indent=28.0)
    pdf.add_bullet("4b. ", "Pada menu sidebar domain, buka menu 'Workers Routes' -> klik tombol 'Add route'.", indent=28.0)
    pdf.add_bullet("4c. ", "Isi formulir Workers Route persis sesuai konfigurasi berikut lalu klik 'Save':", indent=28.0)
    pdf.add_kv_box(
        "Konfigurasi Wajib Workers Route di Cloudflare",
        [
            ("Route", f"{target_host}/*"),
            ("Worker", worker_name),
            ("Failure mode", "Fail open (proceed)  [SANGAT DISARANKAN]"),
        ],
        indent=28.0,
    )
    pdf.add_callout(
        "Penting: Akhiran /* Wajib Disertakan!",
        f"Pastikan kolom Route berakhiran tanda bintang ({target_host}/*). Tanpa akhiran /*, Worker hanya akan melindungi halaman depan '/' saja dan tidak memeriksa halaman /login, /search, atau endpoint API lainnya.",
        kind="warning",
        indent=28.0,
    )

    pdf.add_step_header(
        5,
        "Verifikasi Status DNS Record = Proxied (Awan Oranye)",
        "Cloudflare Worker hanya berjalan apabila trafik melewati proxy Cloudflare."
    )
    pdf.add_bullet("5a. ", "Masih di menu domain Cloudflare Anda, klik 'DNS' -> 'Records'.", indent=28.0)
    pdf.add_bullet("5b. ", f"Cari record A / AAAA / CNAME untuk host '{target_host}'.", indent=28.0)
    pdf.add_bullet("5c. ", "Pastikan kolom 'Proxy status' menampilkan ikon awan ORANYE bertuliskan 'Proxied'. Jika masih abu-abu ('DNS only'), klik Edit lalu aktifkan toggle Proxy dan klik Save.", indent=28.0)
    pdf.add_bullet("5d. ", "Jangan mengubah IP / CNAME target hosting Anda (misalnya cname.vercel-dns.com atau IP cPanel tetap dibiarkan apa adanya).", indent=28.0)

    pdf.add_step_header(
        6,
        "Konfirmasi Aktivasi & Cek Status LIVE di Dashboard Verix",
        "Menyelesaikan sinkronisasi status proteksi pada panel SOC Verix."
    )
    pdf.add_bullet("6a. ", "Kembali ke halaman Metode Proteksi -> Tab 1. Cloudflare Worker di Dashboard Verix.", indent=28.0)
    pdf.add_bullet("6b. ", "Centang kotak konfirmasi 'Saya mengonfirmasi menggunakan Cloudflare Worker Edge Connector...', lalu klik 'Konfirmasi & Aktifkan Mode Cloudflare Worker'.", indent=28.0)
    pdf.add_bullet("6c. ", "Buka Dashboard Live SOC website Anda dan pastikan tombol status di bar atas berwarna hijau 'LIVE' (ON). Jika Anda ingin menjeda pemantauan sementara kapan saja, cukup klik tombol LIVE menjadi 'OFF'.", indent=28.0)

    # Section 4: Verifikasi & Pengujian
    pdf.add_section_heading("4. Pengujian & Verifikasi Pasca-Pemasangan")
    pdf.add_para(
        "Lakukan 4 uji verifikasi sederhana berikut dari browser atau terminal untuk memastikan Worker "
        "dan mesin AI Verix bekerja penuh dengan latensi rendah dan 0 false positive:"
    )
    pdf.add_code_block(
        f"# 1. Uji Trafik Normal (Harus Lolos HTTP 200 OK)\n"
        f"curl -I https://{target_host}/\n\n"
        f"# 2. Uji Serangan SQL Injection (Harus Diblokir HTTP 403 + Header X-Verix-WAF: Blocked)\n"
        f"curl -i \"https://{target_host}/?id=1'%20OR%20'1'='1\"\n\n"
        f"# 3. Uji Serangan XSS (Harus Diblokir HTTP 403)\n"
        f"curl -i \"https://{target_host}/?q=%3Cscript%3Ealert(1)%3C/script%3E\"",
        label="Perintah Verifikasi Cepat (Terminal / Browser)",
    )
    pdf.add_bullet("Trafik Normal Lolos: ", f"Membuka https://{target_host}/ di browser tampil normal 100% dan tidak memicu alert palsu di Verix.", marker="[ ]")
    pdf.add_bullet("Kartu Blokir 403 Muncul: ", f"Membuka https://{target_host}/?id=1' OR '1'='1 menampilkan halaman putih-emerald 'Permintaan Diblokir oleh Verix WAF' lengkap dengan Incident Ray ID.", marker="[ ]")
    pdf.add_bullet("Alert Tercatat Real-Time: ", "Di Dashboard SOC Verix, insiden SQL Injection langsung tercatat lengkap dengan IP sumber, endpoint, status 'Diblokir', serta notifikasi Telegram (jika aktif).", marker="[ ]")
    pdf.add_bullet("Toggle LIVE OFF Berfungsi: ", "Saat tombol LIVE diubah ke OFF, uji ulang payload tidak lagi diblokir dan tidak menambah alert baru hingga LIVE dinyalakan kembali.", marker="[ ]")

    # Section 5: Troubleshooting
    pdf.add_section_heading("5. Pemecahan Masalah (Troubleshooting)")
    pdf.add_table(
        headers=["Gejala / Masalah", "Penyebab Umum", "Solusi Perbaikan"],
        rows=[
            [
                "Alert masuk di Verix, tetapi browser tidak menampilkan halaman blokir 403",
                "Script Worker menggunakan mode 'monitor' (bukan 'block'), atau tombol LIVE sedang OFF.",
                "Ganti konstanta VERIX_MODE menjadi \"block\" di Cloudflare Worker lalu Deploy ulang. Pastikan juga tombol LIVE di Dashboard Verix menyala hijau (ON)."
            ],
            [
                "Tidak ada alert sama sekali & tidak ada pemblokiran",
                "DNS Record masih berstatus 'DNS only' (awan abu-abu) atau Workers Route lupa memakai akhiran /*.",
                f"Ubah DNS record {target_host} menjadi Proxied (awan oranye), dan pastikan Workers Route persis {target_host}/*."
            ],
            [
                "Website tampil error 1101 (Worker threw exception)",
                "Kode script terpotong saat copy-paste atau masih ada sisa kode Hello World bawaan.",
                "Unduh ulang file .js dari Verix, hapus seluruh isi editor Worker (Ctrl+A -> Delete), paste ulang dari baris 1 hingga akhir, lalu klik Deploy."
            ],
            [
                "Alamat IP penyerang yang muncul berformat IPv6 (2404:...)",
                "Jaringan ISP / seluler penyerang mendukung dual-stack IPv6 dan Cloudflare meneruskan IP asli via CF-Connecting-IP.",
                "Ini perilaku normal dan akurat (bukan bug). IPv6 adalah alamat publik asli perangkat penyerang."
            ],
            [
                "Ingin menonaktifkan WAF sementara untuk maintenance",
                "Tidak perlu menghapus Worker dari Cloudflare.",
                "Cukup klik tombol hijau 'LIVE' di bar atas Dashboard Verix untuk mengubahnya ke 'OFF' (Bypass otomatis)."
            ],
        ],
        col_ratios=[0.28, 0.32, 0.40],
    )

    filename = f"Panduan_Cloudflare_Worker_Verix_{_slugify(site.name)}.pdf"
    return pdf.build(), filename


# ---------------------------------------------------------------------------
# GUIDE 2: WAF GATEWAY (REVERSE PROXY VERIX)
# ---------------------------------------------------------------------------
def _build_gateway_guide(site, host_url: str) -> Tuple[bytes, str]:
    target_host = _extract_host(site.target_url)
    host_clean = host_url.rstrip("/")
    gateway_url = f"{host_clean}/gateway/{site.public_id}/"
    ddos_req = site.ddos_threshold_req or 100
    ddos_win = site.ddos_window_sec or 10

    pdf = _GuidePDFComposer(
        doc_title=f"Panduan Pemasangan WAF Gateway - {site.name}",
        short_header="PANDUAN METODE 2: WAF GATEWAY (REVERSE PROXY VERIX)",
        accent=C_TEAL,
        accent_dark=C_EMERALD_DARK,
        accent_soft=C_EMERALD_SOFT,
        accent_bd=C_EMERALD_BD,
    )

    pdf.add_hero_banner(
        badge_text="METODE PROTEKSI 2 - REVERSE PROXY WAF GATEWAY",
        title="Panduan Pemasangan WAF Gateway (Reverse Proxy)",
        subtitle="Tata cara lengkap mengaktifkan URL Gateway instan untuk pengujian cepat maupun Full Custom Domain via Nginx & Cloudflare Tunnel.",
        meta_rows=[
            ("Nama Website Target", site.name),
            ("Origin Backend URL", site.target_url),
            ("URL WAF Gateway", gateway_url),
            ("Public Site ID", site.public_id),
            ("Rate Limiter Tier 1", f"{ddos_req} req / {ddos_win} detik per IP"),
            ("Tanggal Dokumen", _now_wib_str()),
        ],
    )

    # Section 1: Ringkasan
    pdf.add_section_heading("1. Ringkasan Arsitektur & Dua Skenario Penggunaan")
    pdf.add_para(
        "WAF Gateway menjadikan server Verix sebagai Reverse Proxy penuh yang berdiri di depan aplikasi "
        "web Anda. Setiap permintaan HTTP/HTTPS diperiksa secara inline oleh Rate Limiter (Tier 1), model "
        "XGBoost Web Attack L7 (Tier 2), dan Dual-Dataset Flow XGBoost L3/L4 (Tier 3) sebelum diteruskan ke origin."
    )
    pdf.add_table(
        headers=["Skenario", "Cara Akses Pengunjung", "Kapan Sebaiknya Dipakai?"],
        rows=[
            [
                "Skenario A:\nURL Gateway Instan",
                gateway_url,
                "Demo proyek, pengujian penetrasi lokal/online, atau validasi blokir HTTP 403/429 cepat tanpa ubah DNS dan tanpa menyentuh kode web."
            ],
            [
                "Skenario B:\nFull Custom Domain (Nginx + Tunnel VPS)",
                f"https://{target_host}/ (Domain Asli)",
                "Khusus admin VPS yang mengelola sendiri Nginx & Cloudflare Tunnel dan ingin domain asli melewati Reverse Proxy Verix secara penuh."
            ],
        ],
        col_ratios=[0.24, 0.34, 0.42],
    )

    # Section 2: Skenario A
    pdf.add_section_heading("2. Bagian A: Pemasangan Cepat via URL WAF Gateway (1 Menit)")
    pdf.add_para(
        "Ikuti langkah berikut jika Anda ingin langsung membuka dan menggunakan link WAF Gateway "
        "tanpa perlu konfigurasi DNS atau akses server VPS:"
    )

    pdf.add_step_header(
        1,
        "Periksa URL Target Backend & Ambang Batas Rate Limiter",
        "Pastikan alamat origin yang terdaftar di Verix aktif dan dapat dijangkau server Verix."
    )
    pdf.add_bullet("1a. ", "Buka menu 'Ubah Website' pada website Anda di Dashboard Verix.", indent=28.0)
    pdf.add_bullet("1b. ", f"Pastikan kolom 'URL Website Target (Origin Backend)' sudah tepat: {site.target_url} (tidak salah ketik http/https atau port).", indent=28.0)
    pdf.add_bullet("1c. ", f"Sesuaikan Sensitivitas Deteksi DDoS (Tier 1) jika diperlukan (saat ini: {ddos_req} request per {ddos_win} detik per IP), lalu klik 'Simpan Informasi Website'.", indent=28.0)

    pdf.add_step_header(
        2,
        "Buka Kunci & Aktifkan Mode WAF Gateway",
        "Secara default, URL Gateway terkunci demi keamanan sampai Anda mengonfirmasinya."
    )
    pdf.add_bullet("2a. ", "Klik tombol 'Metode Proteksi' di bar atas Dashboard, lalu pilih Tab '2. WAF Gateway'.", indent=28.0)
    pdf.add_bullet("2b. ", "Pada kotak kuning 'URL Gateway Masih Terkunci', centang pernyataan konfirmasi.", indent=28.0)
    pdf.add_bullet("2c. ", "Klik tombol hijau 'Konfirmasi & Aktifkan WAF Gateway'.", indent=28.0)
    pdf.add_bullet("2d. ", "Badge status akan berubah menjadi 'Aktif & Terbuka' dan URL Gateway resmi muncul.", indent=28.0)

    pdf.add_step_header(
        3,
        "Akses & Bagikan URL WAF Gateway",
        "Semua lalu lintas melalui URL ini otomatis disaring oleh Verix AI."
    )
    pdf.add_kv_box(
        "URL WAF Gateway Aktif Website Anda",
        [
            ("URL Gateway", gateway_url),
            ("Target Origin", site.target_url),
            ("Header Anti-Duplikasi", "X-NIDS-PROXY: 1 (otomatis ditambahkan Verix)"),
        ],
        indent=28.0,
    )
    pdf.add_bullet("3a. ", "Klik tombol 'Buka Gateway' untuk memverifikasi halaman utama website target tampil normal.", indent=28.0)
    pdf.add_bullet("3b. ", "Untuk menonaktifkan atau mengunci kembali Gateway kapan saja, klik tombol 'Kunci / Nonaktifkan Gateway'.", indent=28.0)

    # Section 3: Skenario B
    pdf.add_section_heading("3. Bagian B (Opsi Lanjutan Admin VPS): Full Custom Domain")
    pdf.add_callout(
        "Peringatan Anti-Infinite-Loop (Wajib Dibaca Admin VPS)",
        f"Sebelum mengarahkan DNS domain {target_host} ke VPS Verix, Anda WAJIB mengubah 'URL Website Target' di Verix menjadi alamat origin internal/terpisah (misalnya http://127.0.0.1:8080 atau subdomain origin seperti https://origin.{target_host}). Jika Target URL tetap mengarah ke domain publik yang sama, server akan mengalami infinite loop (Error 502/508)!",
        kind="danger",
    )

    pdf.add_step_header(
        1,
        "Pisahkan URL Origin di Menu 'Ubah Website' Verix",
        "Contoh: ubah Target URL ke IP internal atau subdomain origin yang tidak diarahkan ke Verix."
    )
    pdf.add_bullet("1a. ", "Buka menu 'Ubah Website' pada target ini di Verix.", indent=28.0)
    pdf.add_bullet("1b. ", "Ubah Target URL ke alamat backend asli (contoh: http://127.0.0.1:8000 atau https://origin-app.domain.com) lalu Simpan.", indent=28.0)

    pdf.add_step_header(
        2,
        "Tambahkan Server Block Nginx di VPS Verix",
        f"Buat file /etc/nginx/sites-available/{target_host} dan sertakan header X-Verix-Custom-Domain."
    )
    pdf.add_code_block(
        f"server {{\n"
        f"    listen 80;\n"
        f"    server_name {target_host};\n\n"
        f"    location / {{\n"
        f"        proxy_pass http://127.0.0.1:5000/gateway/{site.public_id}/;\n"
        f"        proxy_http_version 1.1;\n"
        f"        proxy_buffering off;\n"
        f"        proxy_request_buffering off;\n"
        f"        proxy_set_header Host $host;\n"
        f"        proxy_set_header X-Verix-Custom-Domain $host;\n"
        f"        proxy_set_header X-Real-IP $verix_client_ip;\n"
        f"        proxy_set_header X-Forwarded-For $verix_client_ip;\n"
        f"        proxy_set_header X-Forwarded-Proto $verix_proto;\n"
        f"    }}\n"
        f"}}",
        label=f"/etc/nginx/sites-available/{target_host}",
        indent=28.0,
    )

    pdf.add_step_header(
        3,
        "Aktifkan Konfigurasi & Reload Nginx",
        "Uji sintaks Nginx sebelum melakukan reload agar layanan lain di VPS tidak terganggu."
    )
    pdf.add_code_block(
        f"sudo ln -sf /etc/nginx/sites-available/{target_host} /etc/nginx/sites-enabled/\n"
        f"sudo nginx -t\n"
        f"sudo systemctl reload nginx",
        label="Terminal SSH VPS",
        indent=28.0,
    )

    pdf.add_step_header(
        4,
        "Tambahkan Hostname pada Cloudflare Tunnel (/etc/cloudflared/config.yml)",
        "Jika VPS menggunakan Cloudflare Tunnel (tanpa membuka port 80/443 ke publik)."
    )
    pdf.add_code_block(
        f"ingress:\n"
        f"  - hostname: {target_host}\n"
        f"    service: http://127.0.0.1:80\n"
        f"  # ... (ingress lain biarkan tetap ada)\n"
        f"  - service: http_status:404",
        label="/etc/cloudflared/config.yml (Tambahkan Sebelum Baris 404)",
        indent=28.0,
    )
    pdf.add_code_block(
        "sudo systemctl restart cloudflared\nsudo systemctl status cloudflared --no-pager",
        label="Restart Layanan Cloudflare Tunnel",
        indent=28.0,
    )

    pdf.add_step_header(
        5,
        "Arahkan DNS Record Domain ke Tunnel atau IP VPS",
        "Di Cloudflare Dashboard -> DNS -> Records."
    )
    pdf.add_bullet("5a. ", f"Jika memakai Cloudflare Tunnel: buat/ubah CNAME '{target_host}' mengarah ke '<TUNNEL_ID>.cfargotunnel.com' dengan status Proxied (awan oranye).", indent=28.0)
    pdf.add_bullet("5b. ", f"Jika memakai IP Publik VPS langsung: buat/ubah A-Record '{target_host}' mengarah ke IP Publik VPS Verix.", indent=28.0)

    # Section 4: Pengujian & Troubleshooting
    pdf.add_section_heading("4. Verifikasi Pengujian & Troubleshooting")
    pdf.add_code_block(
        f"# 1. Uji Halaman Normal via Gateway\n"
        f"curl -I \"{gateway_url}\"\n\n"
        f"# 2. Uji Blokir SQL Injection (Harus HTTP 403 Forbidden)\n"
        f"curl -i \"{gateway_url}?id=1'%20OR%20'1'='1\"\n\n"
        f"# 3. Uji Blokir XSS (Harus HTTP 403 Forbidden)\n"
        f"curl -i \"{gateway_url}?q=%3Cscript%3Ealert(1)%3C/script%3E\"",
        label="Uji Fungsional WAF Gateway",
    )

    pdf.add_table(
        headers=["Gejala / Masalah", "Penyebab Umum", "Solusi Perbaikan"],
        rows=[
            [
                "Halaman menampilkan pesan 'Gateway Terkunci (403)'",
                "Metode WAF Gateway belum dikonfirmasi aktif di Verix.",
                "Buka Metode Proteksi -> Tab 2. WAF Gateway -> centang konfirmasi -> klik 'Konfirmasi & Aktifkan WAF Gateway'."
            ],
            [
                "Muncul Error 502 Bad Gateway / Timeout",
                "Origin backend sedang mati, port salah, atau terjadi infinite loop pada Full Custom Domain.",
                "Cek status server origin di menu Ubah Website. Pastikan Target URL bukan domain yang diarahkan balik ke VPS Verix."
            ],
            [
                "Aset CSS / Gambar terlihat berantakan di URL Gateway",
                "Aplikasi origin menggunakan URL absolut (hardcoded domain) pada asset path.",
                "Gunakan Metode 1 (Cloudflare Worker) agar pengunjung tetap mengakses domain asli tanpa rewriting path."
            ],
            [
                "IP penyerang tercatat 127.0.0.1 di Dashboard",
                "Header X-Real-IP / X-Forwarded-For tidak diteruskan dari Nginx VPS.",
                "Pastikan blok proxy_set_header X-Real-IP dan X-Forwarded-For terpasang lengkap sesuai Langkah 2 Bagian B."
            ],
        ],
        col_ratios=[0.28, 0.32, 0.40],
    )

    filename = f"Panduan_WAF_Gateway_Verix_{_slugify(site.name)}.pdf"
    return pdf.build(), filename


# ---------------------------------------------------------------------------
# GUIDE 3: PHP AGENT SENSOR (HOST-BASED MONITORING)
# ---------------------------------------------------------------------------
def _build_agent_guide(site, host_url: str) -> Tuple[bytes, str]:
    target_host = _extract_host(site.target_url)
    host_clean = host_url.rstrip("/")
    ingest_url = f"{host_clean}/api/ingest"

    pdf = _GuidePDFComposer(
        doc_title=f"Panduan Pemasangan Sensor PHP Agent - {site.name}",
        short_header="PANDUAN METODE 3: SENSOR PHP AGENT (HOST-BASED)",
        accent=C_VIOLET,
        accent_dark=C_VIOLET_DARK,
        accent_soft=C_VIOLET_SOFT,
        accent_bd=C_VIOLET_BD,
    )

    pdf.add_hero_banner(
        badge_text="METODE PROTEKSI 3 - HOST-BASED PHP / LARAVEL / CPANEL",
        title="Panduan Pemasangan Sensor PHP Agent Verix",
        subtitle="Tata cara lengkap memasang konektor nids_agent.php dengan prinsip Fail-Open 100% aman pada cPanel, Laravel, WordPress, dan PHP Native.",
        meta_rows=[
            ("Nama Website Target", site.name),
            ("URL Target Asli", site.target_url),
            ("Nama File Konektor", "nids_agent.php"),
            ("Endpoint Telemetri", ingest_url),
            ("API Key Website", site.api_key),
            ("Tanggal Dokumen", _now_wib_str()),
        ],
    )

    # Section 1: Ringkasan
    pdf.add_section_heading("1. Ringkasan Cara Kerja & Prinsip Keamanan Fail-Open")
    pdf.add_para(
        "Sensor PHP Agent (nids_agent.php) adalah konektor ringan satu file untuk website berbasis PHP "
        "(Laravel, CodeIgniter, WordPress, maupun PHP Native) yang berjalan di Shared Hosting / cPanel "
        "atau server yang tidak menggunakan DNS Cloudflare. Setiap permintaan dinamis ke website akan "
        "dikirim telemetrinya (IP asli, URI, Method, User-Agent, dan potongan POST body maks 1 KB) ke "
        "server AI Verix untuk deteksi ancaman real-time."
    )
    pdf.add_bullet("100% Fail-Open (Anti-Error): ", "Seluruh logika dibungkus blok try-catch (\\Throwable) dengan batas timeout koneksi 1.200 ms dan total timeout 2.000 ms. Jika server Verix offline, website Anda tetap berjalan normal tanpa error PHP.")
    pdf.add_bullet("Deteksi IP Asli Cerdas: ", "Otomatis membaca header CF-Connecting-IP, X-Real-IP, X-Forwarded-For, HTTP_CLIENT_IP, hingga REMOTE_ADDR.")
    pdf.add_bullet("Hemat Sumber Daya: ", "Otomatis melewati perintah terminal CLI (artisan/cron), melewati aset statis (.css/.js/gambar/font), dan mencegah duplikasi jika melewati WAF Gateway (X-NIDS-PROXY).")
    pdf.add_callout(
        "Catatan Penting Sifat Kerja Sensor PHP Agent",
        "File nids_agent.php bekerja sebagai Host-Based Telemetry Sensor (mendeteksi serangan dengan AI Verix, mencatat alert ke Dashboard SOC, dan mengirim notifikasi Telegram secara real-time) tanpa mengubah DNS domain Anda. Jika Anda membutuhkan pemblokiran keras HTTP 403/429 langsung di jaringan Edge sebelum menyentuh server PHP, gunakan Metode 1 (Cloudflare Worker).",
        kind="violet",
    )

    # Section 2: Prasyarat
    pdf.add_section_heading("2. Prasyarat Lingkungan Server Target")
    pdf.add_bullet("Versi PHP: ", "PHP 7.4, PHP 8.0, PHP 8.1, PHP 8.2, atau PHP 8.3.", marker="[ ]")
    pdf.add_bullet("Koneksi Keluar (Outbound HTTPS): ", f"Ekstensi PHP cURL aktif (disarankan) atau allow_url_fopen = On agar server bisa mengirim POST JSON ke {ingest_url}.", marker="[ ]")
    pdf.add_bullet("Akses File Website: ", "Akses File Manager cPanel, FTP/SFTP, SSH, atau repository GitHub (jika deploy via Vercel/PaaS).", marker="[ ]")

    # Section 3: Step-by-Step
    pdf.add_section_heading("3. Langkah Pemasangan Step-by-Step")

    pdf.add_step_header(
        1,
        "Unduh File Sensor Otomatis (nids_agent.php)",
        "File yang diunduh sudah otomatis berisi URL Server Verix dan API Key unik website Anda."
    )
    pdf.add_bullet("1a. ", f"Buka halaman Metode Proteksi -> Tab 3. Sensor PHP untuk website {site.name}.", indent=28.0)
    pdf.add_bullet("1b. ", "Klik tombol 'Unduh nids_agent.php' dan simpan file tersebut di komputer Anda.", indent=28.0)
    pdf.add_bullet("1c. ", "Jaga kerahasiaan file ini karena berisi NIDS_API_KEY pribadi website Anda (jangan diunggah ke repository publik terbuka tanpa perlindungan).", indent=28.0)

    pdf.add_step_header(
        2,
        "Unggah nids_agent.php ke Direktori yang Tepat",
        "Lokasi peletakan file bergantung pada jenis framework / CMS yang Anda gunakan:"
    )
    pdf.add_table(
        headers=["Platform / Hosting", "Lokasi Upload nids_agent.php", "File Entry Point yang Diedit"],
        rows=[
            ["Laravel (cPanel / VPS)", "Folder public/nids_agent.php", "public/index.php"],
            ["Laravel di Vercel (GitHub)", "Simpan di public/nids_agent.php lalu git push", "public/index.php"],
            ["WordPress (cPanel / VPS)", "Root public_html/nids_agent.php (sejajar wp-config.php)", "wp-config.php (atau index.php)"],
            ["CodeIgniter 4", "Folder public/nids_agent.php", "public/index.php"],
            ["PHP Native (cPanel)", "Folder public_html/nids_agent.php", "public_html/index.php"],
        ],
        col_ratios=[0.28, 0.40, 0.32],
        indent=28.0,
    )

    pdf.add_step_header(
        3,
        "Sisipkan Blok Pemanggil Aman (Fail-Open) di Entry Point",
        "Buka file entry point (contoh: public/index.php) lalu tempelkan kode berikut tepat di bawah baris pertama <?php:"
    )
    pdf.add_code_block(
        "<?php\n"
        "// Sensor Verix (Fail-Open: Website dijamin tidak akan pernah error)\n"
        "try {\n"
        "    if (file_exists(__DIR__ . '/nids_agent.php')) {\n"
        "        require_once __DIR__ . '/nids_agent.php';\n"
        "    }\n"
        "} catch (\\Throwable $e) {}\n\n"
        "// ... (kode bawaan Laravel / PHP / WordPress Anda biarkan di bawah ini)",
        label="public/index.php (atau index.php / wp-config.php)",
        indent=28.0,
    )
    pdf.add_callout(
        "Tips Khusus Laravel & WordPress",
        "Pada Laravel, letakkan blok kode di atas SEBELUM baris 'require __DIR__./../vendor/autoload.php' agar serangan terdeteksi seawal mungkin. Pada WordPress, letakkan di awal file wp-config.php sebelum baris require_once ABSPATH.'wp-settings.php' sehingga semua halaman termasuk wp-login.php dan wp-admin ikut terpantau.",
        kind="info",
        indent=28.0,
    )

    pdf.add_step_header(
        4,
        "Verifikasi Isi Konfigurasi di Dalam nids_agent.php (Opsional)",
        "Pastikan konstanta berikut sudah terisi otomatis (terutama jika Anda memindahkan domain Verix):"
    )
    pdf.add_code_block(
        f"define('NIDS_SERVER_URL', '{host_clean}');\n"
        f"define('NIDS_API_KEY', '{site.api_key}');",
        label="Baris 16-21 di dalam nids_agent.php",
        indent=28.0,
    )

    pdf.add_step_header(
        5,
        "Konfirmasi & Aktifkan Mode Sensor PHP di Dashboard Verix",
        "Menandai website ini menggunakan mode konektor PHP Agent."
    )
    pdf.add_bullet("5a. ", "Kembali ke halaman Metode Proteksi -> Tab 3. Sensor PHP di Verix.", indent=28.0)
    pdf.add_bullet("5b. ", "Centang pernyataan konfirmasi 'Saya mengonfirmasi akan menggunakan Sensor PHP Agent...'.", indent=28.0)
    pdf.add_bullet("5c. ", "Klik tombol 'Konfirmasi & Aktifkan Mode PHP Agent'.", indent=28.0)
    pdf.add_bullet("5d. ", "Pastikan tombol status 'LIVE' di bar atas Dashboard Verix berada pada posisi ON (hijau).", indent=28.0)

    # Section 4: Verifikasi
    pdf.add_section_heading("4. Pengujian & Verifikasi Pasca-Pemasangan")
    pdf.add_para(
        "Setelah file terpasang (dan selesai git push jika memakai Vercel), lakukan 3 langkah pengujian "
        "berikut untuk memastikan konektor PHP aktif mengirim telemetri ke Verix:"
    )
    pdf.add_code_block(
        f"# 1. Buka halaman utama (verifikasi website tidak error & status di Verix jadi 'Terhubung')\n"
        f"curl -I https://{target_host}/\n\n"
        f"# 2. Kirim payload uji SQL Injection ke domain target\n"
        f"curl -s \"https://{target_host}/?id=1'%20OR%20'1'='1\" > /dev/null\n\n"
        f"# 3. Kirim payload uji XSS ke domain target\n"
        f"curl -s \"https://{target_host}/?q=%3Cscript%3Ealert(1)%3C/script%3E\" > /dev/null",
        label="Perintah Verifikasi Sensor PHP",
    )
    pdf.add_bullet("Website Tetap Normal: ", f"Halaman {site.target_url} terbuka normal tanpa pesan warning/notice PHP.", marker="[ ]")
    pdf.add_bullet("Status Konektor Terhubung: ", "Badge status website di Dashboard SOC Verix berubah menjadi 'Terhubung'.", marker="[ ]")
    pdf.add_bullet("Alert Masuk ke SOC: ", "Payload uji SQLi & XSS di atas muncul di tabel 'Alert Terbaru & Log Pemblokiran' dalam 1-3 detik.", marker="[ ]")

    # Section 5: Troubleshooting
    pdf.add_section_heading("5. Pemecahan Masalah (Troubleshooting)")
    pdf.add_table(
        headers=["Gejala / Masalah", "Penyebab Umum", "Solusi Perbaikan"],
        rows=[
            [
                "Alert tidak muncul sama sekali di Dashboard Verix",
                "File nids_agent.php berada di folder berbeda dengan index.php, atau firewall Shared Hosting memblokir koneksi keluar HTTPS.",
                "Pastikan nids_agent.php sejajar dengan index.php (di dalam folder public/ untuk Laravel). Cek juga apakah ekstensi php-curl aktif di cPanel -> Select PHP Version."
            ],
            [
                "Website terasa sedikit melambat (1-2 detik)",
                "Server hosting membutuhkan waktu untuk menghubungi server Verix secara sinkron via cURL.",
                "Pastikan koneksi hosting ke verix.my.id lancar. Untuk performa 0ms/sub-ms di level Edge, pertimbangkan beralih ke Metode 1 (Cloudflare Worker)."
            ],
            [
                "Payload POST form tidak terdeteksi",
                "Form mengirimkan multipart/form-data besar atau file upload (sengaja dilewati demi performa).",
                "Pastikan pengujian menggunakan query string GET, x-www-form-urlencoded, atau application/json (sampel body dibaca hingga 1.000 karakter)."
            ],
            [
                "Hanya halaman depan yang terpantau, halaman lain tidak",
                "Website PHP Native memiliki banyak file .php terpisah (login.php, search.php) yang tidak melewati index.php.",
                "Sisipkan blok require_once nids_agent.php pada file konfigurasi global (misalnya config.php / header.php) yang di-include oleh semua halaman."
            ],
            [
                "Ingin menonaktifkan sementara tanpa hapus kode",
                "Tidak perlu mengedit ulang index.php.",
                "Cukup matikan tombol 'LIVE' menjadi 'OFF' di Dashboard Verix, atau ubah nama file nids_agent.php sementara (karena memakai file_exists, website tetap jalan normal)."
            ],
        ],
        col_ratios=[0.28, 0.32, 0.40],
    )

    filename = f"Panduan_Sensor_PHP_Verix_{_slugify(site.name)}.pdf"
    return pdf.build(), filename


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------
def build_protection_guide_pdf(site, mode: str, host_url: str, worker_mode: str = "block") -> Tuple[bytes, str]:
    """
    Generate a detailed step-by-step PDF setup guide for the requested protection method.

    Args:
        site: Website SQLAlchemy model instance.
        mode: 'worker', 'gateway', or 'agent'.
        host_url: Base URL of the Verix server (e.g. 'https://verix.my.id').
        worker_mode: For 'worker' guide, 'block' (default) or 'monitor'.

    Returns:
        Tuple (pdf_bytes, suggested_filename).
    """
    clean_mode = (mode or "worker").strip().lower()
    if clean_mode == "gateway":
        return _build_gateway_guide(site, host_url)
    if clean_mode == "agent":
        return _build_agent_guide(site, host_url)
    wm = "monitor" if str(worker_mode or "").strip().lower() == "monitor" else "block"
    return _build_worker_guide(site, host_url, worker_mode=wm)
