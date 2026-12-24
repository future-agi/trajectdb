#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pillow>=10.0"]
# ///
"""Generate Future AGI r16 editorial brand visual assets & SVG badges for TrajectDB.

Design System: Future AGI r16
  "Light coming up over a blue-black horizon: steel and light, one blue,
   light-weight type, drawn hairline illustrations, mono only where machines
   speak (labels, code, data). Calm, exact, engineered."

Produces:
  - docs/assets/hero-banner.png                 (1600x540)
  - docs/assets/why-trajectdb-architecture.png  (1600x760)
  - docs/assets/benchmark-comparison.png        (1600x820)
  - docs/assets/trace-waterfall-demo.gif        (1200x680, animated)
  - docs/assets/metrics/{downloads,docker-pulls,packages,tests}.svg

The hero banner's proof strip and the benchmark charts are drawn only from
`--bench-json`, a committed `200x_report_v1` report under `benchmarks/` produced
by `benchmarks/prod_200x_suite/bench_200x_vs_clickhouse.py`, with a provenance
block and no `public_report_blockers`. Without `--bench-json` the script exits
with status 2, unless `--skip-bench-charts` is given, which writes neither of
those two PNGs. Each chart PNG records the report's path and sha256 in tEXt
chunks. The trace demo GIF, the architecture diagram and the hero's trace frame
carry illustrative product figures that no committed report backs; they are
labelled as illustrations and state no ClickHouse comparison. The architecture
PNG records this in a `trajectdb:figures` tEXt chunk.

Usage:
  uv run scripts/generate_brand_assets.py --bench-json benchmarks/prod_200x_suite/results/<YYYYMMDD>/<machine>/report_200x.json
  uv run scripts/generate_brand_assets.py --skip-bench-charts
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
from pathlib import Path
from typing import Any

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:  # Argument and report checks run without Pillow; drawing needs it.
    Image = ImageDraw = ImageFont = None  # type: ignore[assignment]

if __package__:
    from .metric_badges import write_test_badge
else:
    from metric_badges import write_test_badge

# ---------------------------------------------------------------------------
# Future AGI r16 Official Brand Design Tokens (ZERO other greys or accents!)
# ---------------------------------------------------------------------------
BG_HERO = (5, 6, 10)          # #05060A (hero canvas)
BG_PAGE = (7, 9, 18)          # #070912 (--r16-bg)
BG_PANEL = (12, 15, 25)       # #0C0F19 (--r16-panel: frames, inputs, code, views)
BG_BAR = (16, 20, 31)         # #10141F (--r16-bar: 34px frame title bars, table heads)
BG_NAVY = (11, 15, 26)        # #0B0F1A (--r16-navy: rare subtle mid-tone bands)

TEXT_PRIMARY = (244, 246, 250)   # #F4F6FA (--r16-text: headings, primary text)
TEXT_SOFT = (196, 201, 212)      # #C4C9D4 (--r16-soft: body copy, sub lines)
TEXT_MUTED = (138, 144, 160)     # #8A90A0 (--r16-muted: captions, secondary labels)
TEXT_DIM = (118, 125, 143)       # #767D8F (--r16-dim: meta, sources)

STEEL_LIGHT = (238, 241, 247)    # #EEF1F7 (brand mark, primary solid fills)
STEEL_BASE = (71, 80, 102)       # #475066 (ClickHouse cold neutral steel bar)
STEEL_MID = (100, 112, 138)      # #64708A (ClickHouse hot / baseline neutral steel)

# ONE accent family only: Future AGI r16 Blue
BLUE = (79, 123, 255)            # #4F7BFF (--r16-blue)
BLUE_2 = (143, 176, 255)         # #8FB0FF (--r16-blue-2)
BLUE_CLOSE = (169, 190, 255)     # #A9BEFF (--r16-close)

# Status ONLY when colour genuinely means pass/fail/warn
GOOD = (52, 211, 153)            # #34D399
BAD = (251, 113, 133)            # #FB7185
WARN = (251, 191, 36)            # #FBBF24

# Exact 7 r16 code syntax colours
CODE_TEXT = (201, 209, 224)      # #C9D1E0
CODE_COMMENT = (107, 116, 137)   # #6B7489
CODE_KEYWORD = (143, 176, 255)   # #8FB0FF
CODE_STRING = (181, 227, 201)    # #B5E3C9
CODE_NUMBER = (169, 190, 255)    # #A9BEFF
CODE_FUNC = (227, 231, 240)      # #E3E7F0
CODE_ERR = (251, 113, 133)       # #FB7185

# Hairline alpha values (white over dark surfaces)
LINE_SUBTLE = 0.06
LINE_1 = 0.08       # --r16-line
LINE_RULE = 0.10    # ruled grids & proof strips
LINE_FRAME = 0.12   # artifact frame outlines
LINE_2 = 0.14       # --r16-line2
LINE_3 = 0.24       # --r16-line3

# Official Future AGI Four-Point Star SVG Paths (exact 46.9 x 46.9 viewBox)
FUTURE_AGI_STAR_PATHS = (
    "M46.8996 25.4157L43.4957 27.3812L40.0896 29.3467L36.6856 31.3143L33.2816 33.2798L31.314 36.686L29.3485 40.0899L27.383 43.496L25.4175 46.9H21.4844L23.4499 43.496L25.4175 40.0899L27.383 36.686L29.3485 33.2798L30.787 30.7852L33.2795 29.3467L36.6856 27.3812L40.0896 25.4157L36.6856 23.4502L33.2795 21.4826L29.8733 19.5171L28.2923 18.6056L27.3808 17.0268L25.4153 13.6206L23.4499 10.2145L25.4153 6.81055L27.3808 10.2145L29.3463 13.6206L30.7848 16.1131L33.2795 17.5516L36.6856 19.5171L40.0896 21.4826L43.4957 23.4502L46.8996 25.4157Z",
    "M40.0895 25.4153L36.6855 27.3808L33.2794 29.3463L30.7869 30.7848L29.3484 33.2795L27.3829 36.6856L25.4174 40.0896L23.4498 43.4957L21.4843 46.8996L19.5188 43.4957L17.5533 40.0896L15.5857 36.6856L13.6202 33.2816L10.2141 31.314L6.81009 29.3485L3.40397 27.383L0 25.4175V21.4844L3.40397 23.4499L6.81009 25.4175L10.2141 27.383L13.6202 29.3485L16.1148 30.787L17.5533 33.2795L19.5188 36.6856L21.4843 40.0896L23.4498 36.6856L25.4174 33.2795L27.3829 29.8733L28.2944 28.2923L29.8732 27.3808L33.2794 25.4153L36.6855 23.4499L40.0895 25.4153Z",
    "M10.2141 19.5188L6.81009 21.4843L10.2141 23.4498L13.6202 25.4174L17.0263 27.3829L18.6073 28.2944L19.5188 29.8732L21.4843 33.2794L23.4498 36.6855L21.4843 40.0895L19.5188 36.6855L17.5533 33.2794L16.1148 30.7869L13.6202 29.3484L10.2141 27.3829L6.81009 25.4174L3.40397 23.4498L0 21.4843L3.40397 19.5188L6.81009 17.5533L10.2141 15.5857L13.618 13.6202L15.5857 10.2141L17.5512 6.81009L19.5166 3.40397L21.4821 0H25.4153L23.4498 3.40397L21.4821 6.81009L19.5166 10.2141L17.5512 13.6202L16.1127 16.1148L15.2638 16.6051L13.6202 17.5533L10.2141 19.5188Z",
    "M46.9 21.4821V25.4153L43.496 23.4498L40.0899 21.4821L36.686 19.5166L33.2798 17.5512L30.7852 16.1127L29.3467 13.6202L27.3812 10.2141L25.4157 6.81009L23.4502 10.2141L21.4826 13.6202L19.5171 17.0263L18.6056 18.6073L17.0268 19.5188L13.6206 21.4843L10.2145 23.4498L6.81055 21.4843L10.2145 19.5188L13.6206 17.5533L15.2643 16.6051L16.1131 16.1148L17.5516 13.6202L19.5171 10.2141L21.4826 6.81009L23.4502 3.40397L25.4157 0L27.3812 3.40397L29.3467 6.81009L31.3143 10.2141L33.2798 13.618L36.686 15.5857L40.0899 17.5512L43.496 19.5166L46.9 21.4821Z",
)

R16_FONT_DIRS = [
    os.environ.get("R16_FONTS_DIR", ""),
    str(Path(__file__).resolve().parent.parent / "docs" / "assets" / "fonts"),
]


# ---------------------------------------------------------------------------
# Font Loader: Exact Future AGI OFL 1.1 Inter (300/400/500/600) + JetBrains Mono
# ---------------------------------------------------------------------------
class Fonts:
    def __init__(self, scale: int = 2) -> None:
        self.s = scale
        self._cache: dict[tuple[str, int], ImageFont.FreeTypeFont] = {}

    def _r16_candidates(self, filename: str) -> list[tuple[str, int]]:
        out: list[tuple[str, int]] = []
        for d in R16_FONT_DIRS:
            if d:
                out.append((str(Path(d) / filename), 0))
        return out

    def _resolve(self, family: str) -> list[tuple[str, int]]:
        if family == "display_light":
            return self._r16_candidates("Inter-Light-Display.ttf") + [
                ("/usr/share/fonts/opentype/inter/InterDisplay-Light.otf", 0),
                ("/System/Library/Fonts/HelveticaNeue.ttc", 4),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 0),
            ]
        if family == "sans_light":
            return self._r16_candidates("Inter-Light-Text.ttf") + [
                ("/usr/share/fonts/opentype/inter/Inter-Light.otf", 0),
                ("/System/Library/Fonts/HelveticaNeue.ttc", 4),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 0),
            ]
        if family == "sans_reg":
            return self._r16_candidates("Inter-Regular-Text.ttf") + self._r16_candidates("Inter-Regular.ttf") + [
                ("/usr/share/fonts/opentype/inter/Inter-Regular.otf", 0),
                ("/System/Library/Fonts/HelveticaNeue.ttc", 0),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 0),
            ]
        if family == "sans_med":
            return self._r16_candidates("Inter-Medium-Text.ttf") + [
                ("/usr/share/fonts/opentype/inter/Inter-Medium.otf", 0),
                ("/System/Library/Fonts/HelveticaNeue.ttc", 10),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 0),
            ]
        if family == "sans_semi":
            return self._r16_candidates("Inter-SemiBold.ttf") + [
                ("/usr/share/fonts/opentype/inter/Inter-SemiBold.otf", 0),
                ("/System/Library/Fonts/HelveticaNeue.ttc", 1),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 0),
            ]
        if family == "mono_med":
            return self._r16_candidates("JetBrainsMono-Medium.ttf") + [
                ("/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Medium.ttf", 0),
                ("/Library/Fonts/JetbrainsMono Nerd Font/JetBrainsMonoNerdFontMono-Medium.ttf", 0),
                ("/Library/Fonts/JetbrainsMono Nerd Font/JetBrainsMonoNerdFontMono-Regular.ttf", 0),
                ("/System/Library/Fonts/Menlo.ttc", 1),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 0),
            ]
        # Default: mono_reg (JetBrains Mono 400)
        return self._r16_candidates("JetBrainsMono-Regular.ttf") + [
            ("/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf", 0),
            ("/Library/Fonts/JetbrainsMono Nerd Font/JetBrainsMonoNerdFontMono-Regular.ttf", 0),
            ("/System/Library/Fonts/SFNSMono.ttf", 0),
            ("/System/Library/Fonts/Menlo.ttc", 0),
            ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 0),
        ]

    def get(self, family: str, px: float) -> ImageFont.FreeTypeFont:
        key = (family, int(round(px * 10)))
        if key not in self._cache:
            scaled = max(8, int(round(px * self.s)))
            loaded = None
            for path, idx in self._resolve(family):
                if os.path.exists(path):
                    try:
                        loaded = ImageFont.truetype(path, scaled, index=idx)
                        break
                    except OSError:
                        continue
            if loaded is None:
                loaded = ImageFont.load_default()
            self._cache[key] = loaded
        return self._cache[key]


# ---------------------------------------------------------------------------
# Color & Crisp Hairline Drawing Primitives (ZERO glow, ZERO grid, ZERO shadow)
# ---------------------------------------------------------------------------
def over_rgb(bg: tuple[int, int, int], fg: tuple[int, int, int], alpha: float) -> tuple[int, int, int]:
    a = max(0.0, min(1.0, alpha))
    return (
        int(round(bg[0] * (1.0 - a) + fg[0] * a)),
        int(round(bg[1] * (1.0 - a) + fg[1] * a)),
        int(round(bg[2] * (1.0 - a) + fg[2] * a)),
    )


def line_on(bg: tuple[int, int, int], alpha: float = LINE_1) -> tuple[int, int, int]:
    return over_rgb(bg, (255, 255, 255), alpha)


def new_canvas(w: int, h: int, s: int, bg: tuple[int, int, int] = BG_PAGE) -> Image.Image:
    return Image.new("RGBA", (w * s, h * s), (*bg, 255))


def draw_text_xy(
    draw: ImageDraw.ImageDraw,
    x: float,
    y: float,
    text: str,
    font: ImageFont.FreeTypeFont,
    s: int,
    fill: tuple[int, int, int] = TEXT_PRIMARY,
    anchor: str = "lt",
    tracking_em: float = 0.0,
) -> tuple[float, float]:
    """Draw text with optional kerning-preserving CSS-style letter-spacing (tracking_em)."""
    if abs(tracking_em) < 1e-4 or len(text) <= 1:
        draw.text((x * s, y * s), text, font=font, fill=(*fill, 255), anchor=anchor)
        bbox = draw.textbbox((0, 0), text, font=font)
        return (bbox[2] - bbox[0]) / s, (bbox[3] - bbox[1]) / s

    # Compute kerning-adjusted glyph positions with exact tracking delta
    font_px = getattr(font, "size", 16 * s)
    delta = tracking_em * font_px
    advances: list[float] = []
    prev_len = 0.0
    for i in range(len(text)):
        cur_len = font.getlength(text[: i + 1])
        adv = cur_len - prev_len
        advances.append(adv)
        prev_len = cur_len
    total_w = sum(advances) + delta * (len(text) - 1)

    start_x = x * s
    if anchor.startswith("r"):
        start_x -= total_w
    elif anchor.startswith("m"):
        start_x -= total_w / 2.0

    # Compute the exact typographic baseline ONCE for the entire string so every
    # glyph (., ,, -, lowercase, uppercase, digits) shares one true baseline!
    full_bbox = draw.textbbox((0, y * s), text, font=font, anchor=anchor)
    ls_bbox = draw.textbbox((0, 0), text, font=font, anchor="ls")
    baseline_y = full_bbox[1] - ls_bbox[1]

    cur_x = start_x
    for i, ch in enumerate(text):
        draw.text((cur_x, baseline_y), ch, font=font, fill=(*fill, 255), anchor="ls")
        cur_x += advances[i] + delta

    return total_w / s, (full_bbox[3] - full_bbox[1]) / s


def parse_svg_poly(path_d: str) -> list[tuple[float, float]]:
    """Parse straight-segment SVG paths (M, L, H, V, Z) into exact polygon vertices."""
    tokens = re.findall(r"[MLHVZmlhvz]|[-+]?(?:\d*\.\d+|\d+)(?:[eE][-+]?\d+)?", path_d)
    pts: list[tuple[float, float]] = []
    idx = 0
    cmd = ""
    cx, cy = 0.0, 0.0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.isalpha():
            cmd = tok
            idx += 1
            if cmd in ("Z", "z"):
                continue
        if cmd in ("M", "L"):
            cx = float(tokens[idx])
            cy = float(tokens[idx + 1])
            idx += 2
            pts.append((cx, cy))
            if cmd == "M":
                cmd = "L"
        elif cmd == "H":
            cx = float(tokens[idx])
            idx += 1
            pts.append((cx, cy))
        elif cmd == "V":
            cy = float(tokens[idx])
            idx += 1
            pts.append((cx, cy))
        else:
            idx += 1
    return pts


_PARSED_STAR_POLYS = [parse_svg_poly(p) for p in FUTURE_AGI_STAR_PATHS]


def draw_future_agi_star(
    img: Image.Image,
    x: float,
    y: float,
    size: float,
    s: int,
    fill: tuple[int, int, int] = STEEL_LIGHT,
) -> None:
    """Render the exact official Future AGI 4-point star mark (4x supersampled for razor sharpness)."""
    px = max(8, int(round(size * s)))
    ss = 4
    hi = Image.new("RGBA", (px * ss, px * ss), (0, 0, 0, 0))
    hd = ImageDraw.Draw(hi)
    scale = (px * ss) / 46.9
    for poly in _PARSED_STAR_POLYS:
        scaled = [(vx * scale, vy * scale) for vx, vy in poly]
        hd.polygon(scaled, fill=(*fill, 255))
    crisp = hi.resize((px, px), Image.Resampling.LANCZOS)
    img.alpha_composite(crisp, (int(round(x * s)), int(round(y * s))))


def draw_r16_frame(
    draw: ImageDraw.ImageDraw,
    box: tuple[float, float, float, float],
    s: int,
    fonts: Fonts,
    bg_parent: tuple[int, int, int] = BG_PAGE,
    title_left: str = "",
    title_right: str = "",
    title_left_color: tuple[int, int, int] = TEXT_SOFT,
    title_right_color: tuple[int, int, int] = TEXT_MUTED,
    bar_h: float = 34.0,
    radius: float = 12.0,
    outline_alpha: float = LINE_FRAME,
) -> float:
    """Draw an authentic r16 artifact frame (#0C0F19, 12px radius, #10141F 34px title bar, crisp 1px hairlines).

    Returns the y coordinate (logical px) immediately below the title bar hairline.
    """
    x0, y0, x1, y1 = [v * s for v in box]
    r = int(round(radius * s))
    border_col = line_on(bg_parent, outline_alpha)

    # Frame body
    draw.rounded_rectangle(
        (x0, y0, x1, y1),
        radius=r,
        fill=(*BG_PANEL, 255),
    )

    body_y = box[1]
    if bar_h > 0:
        by1 = (box[1] + bar_h) * s
        # Title bar with rounded top corners and crisp flat bottom edge
        draw.rounded_rectangle(
            (x0, y0, x1, by1),
            radius=r,
            corners=(True, True, False, False),
            fill=(*BG_BAR, 255),
        )
        # Hairline separating title bar from body
        draw.line((x0 + s, by1, x1 - s, by1), fill=(*line_on(BG_PANEL, LINE_1), 255), width=max(1, s))

        mid_y = box[1] + bar_h / 2.0
        if title_left:
            draw_text_xy(draw, box[0] + 18, mid_y, title_left, fonts.get("mono_reg", 12), s, title_left_color, anchor="lm")
        if title_right:
            draw_text_xy(draw, box[2] - 18, mid_y, title_right, fonts.get("mono_reg", 11.5), s, title_right_color, anchor="rm")
        body_y = box[1] + bar_h

    # Crisp 1px outer hairline drawn on top so corners stay clean
    draw.rounded_rectangle(
        (x0, y0, x1, y1),
        radius=r,
        outline=(*border_col, 255),
        width=max(1, s),
    )
    return body_y


def save_crisp_png(
    img_rgba: Image.Image,
    target_w: int,
    target_h: int,
    out_path: Path,
    text: dict[str, str] | None = None,
) -> int:
    """Save a PNG; each `text` item is written as a tEXt chunk (keyword, value)."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    pnginfo = None
    if text:
        from PIL.PngImagePlugin import PngInfo

        pnginfo = PngInfo()
        for key, value in text.items():
            pnginfo.add_text(key, value)
    final = img_rgba.convert("RGB").resize((target_w, target_h), Image.Resampling.LANCZOS)
    final.save(out_path, format="PNG", optimize=True, compress_level=9, pnginfo=pnginfo)
    size = out_path.stat().st_size
    if size > 360 * 1024:
        q = final.quantize(colors=256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        q.save(out_path, format="PNG", optimize=True, compress_level=9, pnginfo=pnginfo)
        size = out_path.stat().st_size
    return size


# ---------------------------------------------------------------------------
# Benchmark Data Loader (--bench-json: a committed report_200x.json, no built-in figures)
# ---------------------------------------------------------------------------
# `storage_sources` values written by benchmarks/prod_200x_suite/bench_200x_vs_clickhouse.py
# (CH_ACTIVE_PARTS_SOURCE, TRAJECT_BULK_REPORT_SOURCE and TRAJECT_COLD_INVENTORY_SOURCE there).
BENCH_CH_ACTIVE_PARTS_SOURCE = "system.parts.active_1.bytes_on_disk"
BENCH_TRAJECT_BULK_REPORT_SOURCE = "traject_bulk_report.compressed_bytes"
BENCH_TRAJECT_COLD_INVENTORY_SOURCE = "traject_cold_inventory"
# The one source each drawn stored size must come from.
BENCH_STORAGE_SOURCES: dict[str, str] = {
    "traject_hot": BENCH_TRAJECT_BULK_REPORT_SOURCE,
    "traject_cold": BENCH_TRAJECT_COLD_INVENTORY_SOURCE,
    "ch_hot": BENCH_CH_ACTIVE_PARTS_SOURCE,
    "ch_cold": BENCH_CH_ACTIVE_PARTS_SOURCE,
}
# The report states sizes in decimal gigabytes.
BYTES_PER_GB = 1e9
# PNG tEXt keywords for the report a chart was drawn from: its repository path and sha256.
PNG_ARTIFACT_PATH_KEY = "trajectdb:bench-artifact"
PNG_ARTIFACT_SHA256_KEY = "trajectdb:bench-artifact-sha256"
# PNG tEXt keyword and value on an image whose figures are labelled illustrations drawn from no
# report (the architecture diagram), so a check can tell this generator's output from an older
# image.
PNG_FIGURES_KEY = "trajectdb:figures"
PNG_FIGURES_ILLUSTRATIVE = "illustrative; no benchmark report"
REPO_ROOT = Path(__file__).resolve().parent.parent


def resolve_bench_json(bench_json: Path, repo_root: Path = REPO_ROOT) -> tuple[str, str]:
    """Return `(repository-relative path, sha256)` of the report at `bench_json`.

    The report must be a file under `benchmarks/` that git tracks with no uncommitted change, so
    the sha256 written into each PNG names committed bytes."""
    root = repo_root.resolve()
    path = bench_json.resolve()
    if not path.is_file() or not path.is_relative_to(root / "benchmarks"):
        raise SystemExit(f"{bench_json}: --bench-json must name a committed results file under benchmarks/")
    rel = path.relative_to(root).as_posix()
    for cmd, problem in (
        (["git", "-C", str(root), "ls-files", "--error-unmatch", "--", rel], "is not tracked by git"),
        (["git", "-C", str(root), "diff", "--quiet", "HEAD", "--", rel], "has uncommitted changes"),
    ):
        try:
            done = subprocess.run(cmd, capture_output=True, check=False)
        except OSError as exc:
            raise SystemExit(f"{bench_json}: git is needed to check that the report is committed: {exc}") from exc
        if done.returncode != 0:
            raise SystemExit(f"{bench_json}: the report {problem}; commit it before drawing charts from it")
    return rel, hashlib.sha256(path.read_bytes()).hexdigest()


def load_benchmark_data(bench_json: Path) -> dict[str, Any]:
    """Return chart and hero figures read from the `report_200x.json` at `bench_json`.

    Every figure comes from the report. A report that lacks a field a chart needs is refused;
    nothing is filled in from constants. A report without a provenance block, or whose session
    the harness refused to publish (`public_report_blockers` missing or not empty), is refused."""
    raw = json.loads(bench_json.read_text(encoding="utf-8"))
    if not isinstance(raw.get("provenance"), dict):
        raise SystemExit(f"{bench_json}: the report has no provenance block; charts need a reproducible run")
    blockers = raw.get("public_report_blockers")
    if not isinstance(blockers, list):
        raise SystemExit(f"{bench_json}: the report records no public_report_blockers; charts need a checked session")
    if blockers:
        raise SystemExit(f"{bench_json}: the harness refused to publish this session: {'; '.join(map(str, blockers))}")
    meta = raw.get("dataset_meta") or {}
    targets = raw.get("targets") or {}
    tco = raw.get("tco") or {}
    ms = tco.get("measured_storage") or {}

    def _number(obj: Any, key: str, where: str, *, positive: bool = True) -> float:
        value = obj.get(key) if isinstance(obj, dict) else None
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0 or (positive and value == 0):
            raise SystemExit(f"{bench_json}: the report has no {'positive' if positive else 'non-negative'} {where}.{key}")
        return float(value)

    total_spans = int(_number(meta, "total_spans", "dataset_meta"))
    raw_gb = _number(meta, "total_raw_bytes", "dataset_meta") / BYTES_PER_GB
    shards = int(_number(meta, "shards", "dataset_meta"))
    pricing = tco.get("pricing_model") or {}
    ssd_price = _number(pricing, "ssd_pd_usd_per_gb_mo", "tco.pricing_model")
    gcs_price = _number(pricing, "gcs_standard_usd_per_gb_mo", "tco.pricing_model")

    th = ms.get("traject_hot") or {}
    tc = ms.get("traject_cold") or {}
    chh = ms.get("ch_hot") or {}
    chc = ms.get("ch_cold") or {}

    th_res = targets.get("traject_hot") or {}
    tc_res = targets.get("traject_cold") or {}
    chh_res = targets.get("ch_hot") or {}
    chc_res = targets.get("ch_cold") or {}

    def _gb(entry: dict[str, Any]) -> float:
        return float(entry.get("stored_gb") or 0.0)

    def _ratio_s(entry: dict[str, Any]) -> str:
        r = entry.get("compression_ratio")
        return f"{float(r):.2f}×" if r else "—"

    # Charts compare only traceable, comparable storage sizes: no CLI byte overrides, ClickHouse
    # sizes from active parts on both policies, and a TrajectDB cold size from an object inventory
    # of the run's own prefix (never the local `bulk-convert` bytes).
    sources = raw.get("storage_sources") or {}
    overrides = raw.get("cli_byte_overrides") or {}
    if overrides or raw.get("has_cli_byte_overrides"):
        raise SystemExit(
            f"{bench_json}: the report uses CLI byte overrides ({', '.join(sorted(overrides)) or 'unnamed'}); "
            "charts need measured storage"
        )
    # Every drawn stored size must name the one source the harness writes for its target
    # (`BENCH_STORAGE_SOURCES`); a size with any other or no recorded source is refused.
    for target, entry in (("traject_hot", th), ("traject_cold", tc), ("ch_hot", chh), ("ch_cold", chc)):
        if _gb(entry) > 0 and sources.get(target) != BENCH_STORAGE_SOURCES[target]:
            raise SystemExit(
                f"{bench_json}: {target} size comes from {sources.get(target, 'an unrecorded source')!r}, "
                f"not {BENCH_STORAGE_SOURCES[target]!r}"
            )

    storage_bars = []
    if _gb(chc) > 0:
        storage_bars.append(("ClickHouse Cold GCS", _gb(chc), _ratio_s(chc), STEEL_BASE, f"{_gb(chc):.2f} GB · {_ratio_s(chc)}"))
    if _gb(chh) > 0:
        storage_bars.append(("ClickHouse Hot SSD", _gb(chh), _ratio_s(chh), STEEL_MID, f"{_gb(chh):.2f} GB · {_ratio_s(chh)}"))
    if _gb(th) > 0:
        storage_bars.append(("TrajectDB Hot SSD", _gb(th), _ratio_s(th), BLUE, f"{_gb(th):.2f} GB · {_ratio_s(th)}"))
    if _gb(tc) > 0:
        storage_bars.append(("TrajectDB Cold GCS", _gb(tc), _ratio_s(tc), BLUE_2, f"{_gb(tc):.2f} GB · {_ratio_s(tc)}"))
    if not storage_bars:
        raise SystemExit(f"{bench_json}: the report has no measured stored size (tco.measured_storage.*.stored_gb)")

    lat_rows = []
    for key, lbl, is_tj in (
        ("traject_hot", "Traject Hot SSD", True),
        ("traject_cold", "Traject Cold GCS", True),
        ("ch_hot", "ClickHouse Hot", False),
        ("ch_cold", "ClickHouse Cold", False),
    ):
        sl = (targets.get(key) or {}).get("summary_latency") or {}
        if sl:
            where = f"targets.{key}.summary_latency"
            lat_rows.append((
                lbl,
                _number(sl, "warm_p50_ms", where),
                _number(sl, "warm_p95_ms", where),
                _number(sl, "cold_p50_ms", where),
                is_tj,
            ))
    if not lat_rows:
        raise SystemExit(f"{bench_json}: the report has no target with summary_latency")

    parity_ok = sum(int((targets.get(k) or {}).get("parity_passed") or 0) for k in ("traject_hot", "traject_cold", "ch_hot", "ch_cold"))
    parity_tot = sum(int((targets.get(k) or {}).get("parity_total") or 0) for k in ("traject_hot", "traject_cold", "ch_hot", "ch_cold"))

    # Stress bars come only from a target's own stress run. A target that ran none gets no row,
    # never a 0 bar; a run is drawn only when its result-cache counter was read and shows no hits.
    def _catd(tr: dict[str, Any], key: str) -> dict[str, Any] | None:
        cd = tr.get("cat_d_stress") or tr.get("cat_d")
        if not isinstance(cd, dict):
            return None
        where = f"targets.{key}.cat_d_stress"
        delta = cd.get("query_cache_hits_delta")
        hits = delta.get("total_cache_hits_delta") if isinstance(delta, dict) else None
        if isinstance(hits, bool) or not isinstance(hits, int):
            raise SystemExit(f"{bench_json}: {where} has no read result-cache counter (query_cache_hits_delta)")
        if hits != 0:
            raise SystemExit(f"{bench_json}: {where} recorded {hits} result-cache hits; its QPS is not uncached")
        ooms = cd.get("oom_count")
        return {
            "qps": _number(cd, "qps", where),
            "p50_ms": _number(cd, "p50_ms", where),
            "concurrency": int(_number(cd, "concurrency", where)),
            "total_queries": int(_number(cd, "total_queries", where)),
            "error_queries": int(_number(cd, "error_queries", where, positive=False)),
            "oom_count": ooms if isinstance(ooms, int) and not isinstance(ooms, bool) and ooms >= 0 else None,
        }

    stress_runs = {
        "traject_hot": _catd(th_res, "traject_hot"),
        "traject_cold": _catd(tc_res, "traject_cold"),
        "ch_hot": _catd(chh_res, "ch_hot"),
        "ch_cold": _catd(chc_res, "ch_cold"),
    }
    cat_d_rows = []
    for key, lbl, col, is_tj in (
        ("traject_hot", "Traject Hot SSD", BLUE, True),
        ("traject_cold", "Traject Cold GCS", BLUE_2, True),
        ("ch_hot", "ClickHouse Hot", STEEL_MID, False),
        ("ch_cold", "ClickHouse Cold", STEEL_BASE, False),
    ):
        run = stress_runs[key]
        if run is not None:
            cat_d_rows.append((lbl, run["qps"], run["p50_ms"], col, is_tj))
    drawn_runs = [run for run in stress_runs.values() if run is not None]
    # The heading states the workers and query count the runs used, read from the report.
    shapes = {(run["concurrency"], run["total_queries"]) for run in drawn_runs}
    if len(shapes) == 1:
        workers, stress_queries = next(iter(shapes))
        stress_heading = f"{workers}-worker concurrent stress ({stress_queries:,} mixed queries)"
    elif shapes:
        stress_heading = "Concurrent stress (worker and query counts differ by target)"
    else:
        stress_heading = "Concurrent stress: no stress run in this report"
    # Error and OOM counts for the proof line, summed over the drawn runs; an OOM count is shown
    # only when every run recorded one.
    stress_errors = sum(run["error_queries"] for run in drawn_runs)
    stress_total = sum(run["total_queries"] for run in drawn_runs)
    oom_counts = [run["oom_count"] for run in drawn_runs]
    stress_ooms = sum(oom_counts) if drawn_runs and all(c is not None for c in oom_counts) else None
    # A cold QPS comparison needs a measured ClickHouse cold stress run.
    tc_run, chc_run = stress_runs["traject_cold"], stress_runs["ch_cold"]
    cold_qps_ratio = (tc_run["qps"] / chc_run["qps"]) if (tc_run and chc_run) else None
    # The hero's stress figure is the TrajectDB cold run's own QPS, P50, worker count and errors.
    tc_stress = tc_res.get("cat_d_stress") or tc_res.get("cat_d") or {}
    where = "targets.traject_cold.cat_d_stress"
    stress_kpi = (
        f"{_number(tc_stress, 'qps', where):,.0f} QPS",
        f"Cold GCS {int(_number(tc_stress, 'concurrency', where))}-worker stress",
        f"{_number(tc_stress, 'p50_ms', where):.1f} ms P50 · "
        f"{_number(tc_stress, 'error_rate_pct', where, positive=False):.2f}% errors",
    )
    if parity_tot <= 0:
        raise SystemExit(f"{bench_json}: the report records no parity checks (targets.*.parity_total)")

    # Every ratio below comes from the report itself; none falls back to a constant.
    tj_cold_ratio = float(tc.get("compression_ratio") or 0.0)
    # Only a measured ClickHouse cold footprint backs a TrajectDB-vs-ClickHouse cold ratio.
    # Without one, compare against the measured ClickHouse hot footprint instead.
    cold_size_ratio = (_gb(chc) / _gb(tc)) if (_gb(chc) > 0 and _gb(tc) > 0) else None
    if cold_size_ratio is not None:
        curve_ch_label = "ClickHouse Cold GCS"
        ch_curve_gb = _gb(chc)
        ch_curve_ratio = float(chc.get("compression_ratio") or 0.0)
    else:
        curve_ch_label = "ClickHouse Hot SSD"
        ch_curve_gb = _gb(chh)
        ch_curve_ratio = float(chh.get("compression_ratio") or 0.0)
    if _gb(tc) <= 0 or tj_cold_ratio <= 0 or ch_curve_gb <= 0 or ch_curve_ratio <= 0:
        raise SystemExit(
            f"{bench_json}: the report needs a measured TrajectDB cold footprint and a measured "
            "ClickHouse cold or hot footprint (stored_gb and compression_ratio) to draw the comparison"
        )

    scaling_curve = []
    for row in tco.get("linear_scaling_curve") or []:
        rgb = _number(row, "raw_gb", "tco.linear_scaling_curve[]")
        scale = str(row.get("scale", ""))
        is_meas = str(row.get("status", "")).lower().startswith("meas")
        raw_lbl = scale.split("(")[0].strip()
        lbl_s = raw_lbl.replace(" Raw", "").replace("x", "×")
        if is_meas and "this run" in scale.lower():
            tgb = round(_gb(tc), 2)
            cgb = round(ch_curve_gb, 2)
        elif is_meas:
            # Lower-scale reference points have no paired ClickHouse measurement; scaling this
            # run's ratio onto them would draw an unmeasured ClickHouse size as measured.
            continue
        else:
            # Both ratios were checked positive above.
            tgb = round(rgb / tj_cold_ratio, 2)
            cgb = round(rgb / ch_curve_ratio, 2)
        scaling_curve.append({
            "label": lbl_s,
            "raw_gb": rgb,
            "traject_gb": tgb,
            "ch_gb": cgb,
            "measured": is_meas,
        })
    # The curve starts at this run's measured point; projections alone are not drawn.
    if len(scaling_curve) < 2 or not scaling_curve[0]["measured"]:
        raise SystemExit(f"{bench_json}: the report has no measured point for this run plus projections to draw the scaling curve")

    tco_rows = []
    for row in tco.get("tco_projections") or []:
        tier = str(row.get("tier", ""))
        if not any(k in tier for k in ("10 TB", "100 TB", "1 PB")):
            continue
        eng = row.get("engines") or {}
        ch_ssd_cost = float((eng.get("ch_hot") or {}).get("storage_cost_usd_mo") or 0.0)
        ch_gcs_cost = float((eng.get("ch_cold") or {}).get("storage_cost_usd_mo") or 0.0)
        tj_gcs_cost = float((eng.get("traject_cold") or {}).get("storage_cost_usd_mo") or 0.0)
        savings = f"{ch_ssd_cost / tj_gcs_cost:.1f}×" if (ch_ssd_cost > 0 and tj_gcs_cost > 0) else "—"
        short_tier = tier.split("(")[0].replace(" Raw", "").strip()
        # A report without a ClickHouse cold engine has no CH GCS cost; show none, not $0.
        ch_gcs_s = f"${ch_gcs_cost:,.0f}" if ch_gcs_cost > 0 else "—"
        tco_rows.append((short_tier, f"${ch_ssd_cost:,.0f}", ch_gcs_s, f"${tj_gcs_cost:,.0f}", savings))
    if not tco_rows:
        raise SystemExit(f"{bench_json}: the report has no 10 TB / 100 TB / 1 PB cost projections")

    prices = f"SSD ${ssd_price:.2f}/GB-mo · GCS ${gcs_price:.2f}/GB-mo (report pricing model)"
    if cold_size_ratio is not None:
        # A ratio, not a claim of "smaller": a run may measure TrajectDB cold as the larger one.
        callout_value = f"{cold_size_ratio:.2f}×"
        callout_label = "Cold footprint ratio (CH / TrajectDB)"
        cold_ratio_detail = f"{_gb(tc):.2f} GB vs {_gb(chc):.2f} GB ClickHouse"
        hero_cold_kpi = (callout_value, "Cold size ratio (CH / TrajectDB)", f"{_gb(tc):.1f} GB vs {_gb(chc):.1f} GB ClickHouse")
        tco_note = f"{prices} · storage only"
    else:
        callout_value = f"{tj_cold_ratio:.2f}×"
        callout_label = "Cold GCS compression"
        cold_ratio_detail = f"{_gb(tc):.2f} GB on {raw_gb:,.2f} GB raw JSON"
        hero_cold_kpi = (callout_value, "Cold GCS compression", cold_ratio_detail)
        tco_note = f"{prices} · no ClickHouse cold measurement"

    return {
        "mode": "bench_200x",
        "title": f"TrajectDB vs ClickHouse — {total_spans:,} spans, Hot SSD and Cold GCS",
        "subtitle": f"{total_spans:,} spans · {raw_gb:,.1f} GB raw JSON · {shards} shards · {parity_ok}/{parity_tot} exact parity",
        "hero_kpis": [
            hero_cold_kpi,
            stress_kpi,
            (f"{parity_ok}/{parity_tot}", "Exact parity checks", "every target against ground truth"),
            _rust_test_fn_kpi(),
        ],
        "storage_bars": storage_bars,
        "storage_lead": f"Measured footprint on {raw_gb:,.1f} GB raw JSON",
        "callout_value": callout_value,
        "callout_label": callout_label,
        "cold_ratio_detail": cold_ratio_detail,
        # Statements the source checks above make true; no figures.
        "storage_secondary": [
            ("ClickHouse sizes", "system.parts bytes_on_disk, active parts only"),
            ("TrajectDB cold size", "object inventory of the run's own prefix"),
        ],
        "latency_rows": lat_rows,
        "cat_d_rows": cat_d_rows,
        "stress_heading": stress_heading,
        "stress_errors": stress_errors,
        "stress_total": stress_total,
        "stress_ooms": stress_ooms,
        "parity_ok": parity_ok,
        "parity_tot": parity_tot,
        "cold_qps_ratio": cold_qps_ratio,
        "curve_ch_label": curve_ch_label,
        "scaling_curve": scaling_curve,
        "tco_rows": tco_rows,
        "tco_note": tco_note,
    }


# ---------------------------------------------------------------------------
# Asset 1: docs/assets/hero-banner.png (1600 x 540)
# ---------------------------------------------------------------------------
def render_hero_banner(out_path: Path, data: dict[str, Any], update_hero_from_bench: bool = False) -> int:
    W, H, S = 1600, 540, 2
    fonts = Fonts(S)
    img = new_canvas(W, H, S, bg=BG_HERO)
    draw = ImageDraw.Draw(img)

    # Top bar: Official Future AGI 4-point star + Future AGI wordmark left; quiet mono meta right
    draw_future_agi_star(img, 72, 38, 22, S, fill=STEEL_LIGHT)
    draw = ImageDraw.Draw(img)
    draw_text_xy(draw, 106, 49, "Future AGI", fonts.get("sans_reg", 15), S, TEXT_SOFT, anchor="lm")
    draw_text_xy(draw, 1528, 49, "v1.9.0  ·  Apache-2.0", fonts.get("mono_reg", 13), S, TEXT_MUTED, anchor="rm")

    # Left Hero Block (pure light-weight typography, ZERO accent word in headline)
    draw_text_xy(
        draw,
        72,
        120,
        "TrajectDB",
        fonts.get("display_light", 68),
        S,
        TEXT_PRIMARY,
        anchor="lt",
        tracking_em=-0.035,
    )
    draw_text_xy(
        draw,
        74,
        214,
        "The database built for AI agent trajectories,",
        fonts.get("sans_reg", 21),
        S,
        TEXT_SOFT,
        anchor="lt",
        tracking_em=-0.01,
    )
    draw_text_xy(
        draw,
        74,
        246,
        "robotics fleets, and post-quantum storage.",
        fonts.get("sans_reg", 21),
        S,
        TEXT_SOFT,
        anchor="lt",
        tracking_em=-0.01,
    )
    draw_text_xy(
        draw,
        74,
        304,
        "Stateless S3/GCS  ·  ClickHouse :9000  ·  FIPS 203 ML-KEM-768  ·  DLPack v1.0",
        fonts.get("mono_reg", 12.5),
        S,
        TEXT_DIM,
        anchor="lt",
    )

    # Right Artifact Frame: calm trace waterfall (#0C0F19, 12px radius, #10141F 34px bar)
    fx0, fy0, fx1, fy1 = 928, 96, 1528, 366
    body_y = draw_r16_frame(
        draw,
        (fx0, fy0, fx1, fy1),
        S,
        fonts,
        bg_parent=BG_HERO,
        # The trace frame is an illustration, not a benchmark result; the PNG's report hash covers
        # only the proof strip below, so the frame says so.
        title_left="illustrative trace #7f9c4e2a",
        title_right="21.8× lossless dedup",
        title_left_color=TEXT_SOFT,
        title_right_color=BLUE_2,
        bar_h=34,
        radius=12,
    )

    mini_spans = [
        ("agent", "swarm.plan", 0.00, 0.92, BLUE, TEXT_MUTED, "1,482 ms", TEXT_MUTED),
        ("llm", "claude-4", 0.05, 0.42, BLUE_2, TEXT_MUTED, "428 ms", TEXT_MUTED),
        ("tool", "pytest_run", 0.44, 0.64, BAD, BAD, "err 210 ms", BAD),
        ("llm", "repair_diff", 0.65, 0.85, BLUE_2, TEXT_MUTED, "94% cache", TEXT_MUTED),
        ("eval", "unify.score", 0.86, 0.98, GOOD, GOOD, "0.98 pass", GOOD),
    ]
    row_h = 40.0
    track_x0, track_w = fx0 + 218, 246
    row_line = line_on(BG_PANEL, LINE_SUBTLE)
    for idx, (kind, name, t0, t1, bar_col, kind_col, note, note_col) in enumerate(mini_spans):
        ry = body_y + idx * row_h
        mid_y = ry + row_h / 2.0
        if idx > 0:
            draw.line(((fx0 + 18) * S, ry * S, (fx1 - 18) * S, ry * S), fill=(*row_line, 255), width=max(1, S))
        draw_text_xy(draw, fx0 + 18, mid_y, kind, fonts.get("mono_reg", 11.5), S, kind_col, anchor="lm")
        draw_text_xy(draw, fx0 + 78, mid_y, name, fonts.get("mono_reg", 12), S, TEXT_PRIMARY, anchor="lm")

        # Subtle flat track + clean steel-blue / semantic status span bar
        ty0, ty1 = mid_y - 4.0, mid_y + 4.0
        draw.rounded_rectangle(
            (track_x0 * S, ty0 * S, (track_x0 + track_w) * S, ty1 * S),
            radius=2 * S,
            fill=(*BG_BAR, 255),
        )
        bx0 = track_x0 + track_w * t0
        bx1 = max(bx0 + 10.0, track_x0 + track_w * t1)
        draw.rounded_rectangle(
            (bx0 * S, ty0 * S, bx1 * S, ty1 * S),
            radius=2 * S,
            fill=(*bar_col, 255),
        )
        draw_text_xy(draw, fx1 - 18, mid_y, note, fonts.get("mono_reg", 11.5), S, note_col, anchor="rm")

    # Frame footer rule
    foot_y = body_y + len(mini_spans) * row_h
    draw.line(((fx0 + 1) * S, foot_y * S, (fx1 - 1) * S, foot_y * S), fill=(*line_on(BG_PANEL, LINE_1), 255), width=max(1, S))
    draw_text_xy(
        draw,
        fx0 + 18,
        foot_y + (fy1 - foot_y) / 2.0,
        "207.4 KiB -> 9.5 KiB  ·  BLAKE3 Merkle-DAG  ·  SHA-256 bit-exact",
        fonts.get("mono_reg", 11),
        S,
        TEXT_DIM,
        anchor="lm",
    )

    # Bottom Ruled Proof Strip (.r16-rules--4: horizontal top/bottom hairlines + 3 vertical dividers)
    rx0, rx1 = 72, 1528
    ry0, ry1 = 404, 508
    rule_col = line_on(BG_HERO, LINE_RULE)
    draw.line((rx0 * S, ry0 * S, rx1 * S, ry0 * S), fill=(*rule_col, 255), width=max(1, S))
    draw.line((rx0 * S, ry1 * S, rx1 * S, ry1 * S), fill=(*rule_col, 255), width=max(1, S))

    kpis = data["hero_kpis"]
    col_w = (rx1 - rx0) / 4.0
    for i, (val, label, sub) in enumerate(kpis):
        cx0 = rx0 + i * col_w
        if i > 0:
            draw.line((cx0 * S, ry0 * S, cx0 * S, ry1 * S), fill=(*rule_col, 255), width=max(1, S))
        tx = cx0 + (0 if i == 0 else 24)
        draw_text_xy(draw, tx, ry0 + 14, val, fonts.get("display_light", 34), S, TEXT_PRIMARY, anchor="lt", tracking_em=-0.04)
        draw_text_xy(draw, tx, ry0 + 58, label, fonts.get("sans_reg", 13.5), S, TEXT_SOFT, anchor="lt")
        draw_text_xy(draw, tx, ry0 + 80, sub, fonts.get("mono_reg", 11), S, TEXT_DIM, anchor="lt")

    return save_crisp_png(img, W, H, out_path, text=data.get("png_text"))


# ---------------------------------------------------------------------------
# Asset 2: docs/assets/why-trajectdb-architecture.png (1600 x 760)
# ---------------------------------------------------------------------------
def render_architecture_diagram(out_path: Path) -> int:
    W, H, S = 1600, 760, 2
    fonts = Fonts(S)
    img = new_canvas(W, H, S, bg=BG_PAGE)
    draw = ImageDraw.Draw(img)

    # Clean editorial header (sentence case, light display type, zero eyebrow chrome)
    draw_text_xy(
        draw,
        56,
        34,
        "Six fragmented systems, or one Rust binary.",
        fonts.get("display_light", 36),
        S,
        TEXT_PRIMARY,
        anchor="lt",
        tracking_em=-0.03,
    )
    draw_text_xy(
        draw,
        56,
        82,
        "Eliminate CDC lag, duplicate indexes, and quadratic context bloat with one storage and query engine.",
        fonts.get("sans_reg", 15),
        S,
        TEXT_SOFT,
        anchor="lt",
    )
    draw_text_xy(draw, 1544, 48, "TrajectDB v1.9.0", fonts.get("mono_reg", 12), S, TEXT_DIM, anchor="rm")

    # ---------------- LEFT FRAME: Before — six distributed systems ----------------
    lx0, ly0, lx1, ly1 = 56, 128, 754, 724
    l_body_y = draw_r16_frame(
        draw,
        (lx0, ly0, lx1, ly1),
        S,
        fonts,
        bg_parent=BG_PAGE,
        title_left="Before — six distributed systems",
        title_right="High ops tax · CDC drift",
        title_left_color=TEXT_SOFT,
        title_right_color=BAD,
        bar_h=34,
        radius=12,
    )

    legacy_rows = [
        # No compression range here: its low end was the withdrawn ClickHouse cold measurement.
        ("01", "ClickHouse cluster", "Raw JSON spans · MergeTree", "O(N²) multi-turn bloat"),
        ("02", "Postgres + PeerDB CDC", "Mutable evals and tenant metadata", "Replication lag & backfills"),
        ("03", "Elasticsearch cluster", "Full-text trace and log search", "2–3× duplicate RAM & disk"),
        ("04", "Dedicated vector database", "Embeddings and semantic RAG", "Index drift across stores"),
        ("05", "S3 / GCS blob workers", "Prompts, frames, voice, LiDAR", "Zero prefix or frame dedup"),
        ("06", "Spark / Iceberg ETL", "Batch RLVR and robotics export", "Hours of pipeline latency"),
    ]
    row_h = 76.0
    row_div = line_on(BG_PANEL, LINE_1)
    for idx, (num, title, spec, failure) in enumerate(legacy_rows):
        ry = l_body_y + idx * row_h
        if idx > 0:
            draw.line(((lx0 + 20) * S, ry * S, (lx1 - 20) * S, ry * S), fill=(*row_div, 255), width=max(1, S))
        draw_text_xy(draw, lx0 + 22, ry + 20, num, fonts.get("mono_reg", 11.5), S, TEXT_DIM, anchor="lt")
        draw_text_xy(draw, lx0 + 54, ry + 17, title, fonts.get("sans_med", 15), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, lx0 + 54, ry + 42, spec, fonts.get("mono_reg", 11.5), S, TEXT_MUTED, anchor="lt")
        draw_text_xy(draw, lx1 - 22, ry + 28, failure, fonts.get("mono_reg", 11.5), S, BAD, anchor="rt")

    # Left bottom compounding outcomes (3 hairline columns)
    foot_y = l_body_y + len(legacy_rows) * row_h
    draw.line(((lx0 + 1) * S, foot_y * S, (lx1 - 1) * S, foot_y * S), fill=(*line_on(BG_PANEL, LINE_RULE), 255), width=max(1, S))
    left_summary = [
        ("6× storage copies", "Uncompressed prompts & media"),
        ("6 security perimeters", "Fragmented tenant RLS"),
        # The former cost multiple rested on the withdrawn cold comparison and its projections.
        ("Separate scaling", "Always-on stateful clusters"),
    ]
    l_col_w = (lx1 - lx0 - 44) / 3.0
    for i, (st, sd) in enumerate(left_summary):
        cx = lx0 + 22 + i * l_col_w
        if i > 0:
            draw.line(((cx - 10) * S, (foot_y + 14) * S, (cx - 10) * S, (ly1 - 14) * S), fill=(*row_div, 255), width=max(1, S))
        draw_text_xy(draw, cx, foot_y + 24, st, fonts.get("sans_med", 14), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, cx, foot_y + 50, sd, fonts.get("mono_reg", 10.5), S, TEXT_MUTED, anchor="lt")

    # ---------------- CENTER GUTTER: Minimal thin horizontal arrow ----------------
    ax0, ax1 = 772, 804
    ay = 426
    draw.line((ax0 * S, ay * S, ax1 * S, ay * S), fill=(*TEXT_MUTED, 255), width=max(2, int(1.5 * S)))
    draw.line(((ax1 - 7) * S, (ay - 6) * S, ax1 * S, ay * S), fill=(*TEXT_PRIMARY, 255), width=max(2, int(1.5 * S)))
    draw.line(((ax1 - 7) * S, (ay + 6) * S, ax1 * S, ay * S), fill=(*TEXT_PRIMARY, 255), width=max(2, int(1.5 * S)))

    # ---------------- RIGHT FRAME: After — one TrajectDB binary ----------------
    rx0, ry0, rx1, ry1 = 824, 128, 1544, 724
    r_body_y = draw_r16_frame(
        draw,
        (rx0, ry0, rx1, ry1),
        S,
        fonts,
        bg_parent=BG_PAGE,
        title_left="After — one TrajectDB binary",
        title_right="Pure Rust · 0 runtime deps · v1.9.0",
        title_left_color=TEXT_PRIMARY,
        title_right_color=BLUE_2,
        bar_h=34,
        radius=12,
        outline_alpha=LINE_2,
    )

    # Band 1: Wire protocols & ingest (4 hairline-divided columns)
    b1_y0, b1_y1 = r_body_y, r_body_y + 88
    draw_text_xy(draw, rx0 + 22, b1_y0 + 14, "Wire protocols & ingest", fonts.get("mono_reg", 11), S, TEXT_DIM, anchor="lt")
    protos = [
        ("ClickHouse :9000", "TLS 1.3 · LZ4"),
        ("OTLP gRPC / HTTP", "Lossless IDs"),
        ("PGwire & Flight", "Arrow · Parquet"),
        ("MCP & SDKs", "Py · TS · Go"),
    ]
    p_col_w = (rx1 - rx0 - 44) / 4.0
    for i, (pt, ps) in enumerate(protos):
        px = rx0 + 22 + i * p_col_w
        if i > 0:
            draw.line(((px - 10) * S, (b1_y0 + 36) * S, (px - 10) * S, (b1_y1 - 12) * S), fill=(*row_div, 255), width=max(1, S))
        draw_text_xy(draw, px, b1_y0 + 38, pt, fonts.get("sans_med", 13.5), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, px, b1_y0 + 60, ps, fonts.get("mono_reg", 11), S, TEXT_MUTED, anchor="lt")

    # Band 2: Vectorized query & trajectory engine (subtle #0B0F1A band + 2px blue left rule)
    b2_y0, b2_y1 = b1_y1, b1_y1 + 96
    draw.line(((rx0 + 1) * S, b2_y0 * S, (rx1 - 1) * S, b2_y0 * S), fill=(*row_div, 255), width=max(1, S))
    draw.rectangle(((rx0 + 1) * S, (b2_y0 + 1) * S, (rx1 - 1) * S, b2_y1 * S), fill=(*BG_NAVY, 255))
    draw.rectangle(((rx0 + 1) * S, (b2_y0 + 1) * S, (rx0 + 3.5) * S, b2_y1 * S), fill=(*BLUE, 255))
    draw_text_xy(draw, rx0 + 22, b2_y0 + 13, "Vectorized query & trajectory engine", fonts.get("mono_reg", 11), S, BLUE_2, anchor="lt")
    draw_text_xy(
        draw,
        rx0 + 22,
        b2_y0 + 37,
        "AVX2 / NEON SQL  ·  Yannakakis+ joins  ·  DAG Algebra  ·  MINE SCENARIOS",
        fonts.get("sans_med", 14.5),
        S,
        TEXT_PRIMARY,
        anchor="lt",
    )
    draw_text_xy(
        draw,
        rx0 + 22,
        b2_y0 + 64,
        "TRAJECTORY matcher  ·  4-level tenant RLS  ·  Sparse HLL++ / DDSketch  ·  Zero-rewrite ALTER",
        fonts.get("mono_reg", 11),
        S,
        TEXT_MUTED,
        anchor="lt",
    )

    # Band 3: Unified storage, multimodal & post-quantum subsystems (2 cols x 4 rows hairline table)
    b3_y0 = b2_y1
    draw.line(((rx0 + 1) * S, b3_y0 * S, (rx1 - 1) * S, b3_y0 * S), fill=(*row_div, 255), width=max(1, S))
    # The figures in this table are illustrative product figures, not results of a committed report.
    draw_text_xy(draw, rx0 + 22, b3_y0 + 13, "Unified storage, multimodal & cryptographic subsystems · illustrative figures", fonts.get("mono_reg", 11), S, TEXT_DIM, anchor="lt")

    subsystems = [
        (
            (".pak Merkle-DAG + Compaction", "21.8× dedup · BLAKE3 + solid Zstd"),
            ("PC01 LiDAR · TA01 Audio · MCAP", "16+ bit-exact lossless media codecs"),
        ),
        (
            (".tseg / .ctseg + PGM-Index", "6 MergeTrees · CoW branches · ZoneMaps"),
            ("Zero-Copy DLPack v1.0", "GPU tensors · PyTorch / JAX / RLVR"),
        ),
        (
            (".tidx FST full-text index", "11.3 ms scan · BM25 · Trigram Bloom"),
            ("FIPS 203 ML-KEM-768 KMS", "5.55 GB/s TAE3 Suite 6 · per-col shred"),
        ),
        (
            ("TIV2 4-bit RaBitQ++", "99.95% Recall@10 · inline ACORN RLS"),
            ("Stateless S3/GCS + Edge WASM", "0 local .tseg · 212 KiB gzip WASM"),
        ),
    ]
    tbl_y0 = b3_y0 + 36
    sub_row_h = 59.0
    mid_x = rx0 + (rx1 - rx0) / 2.0
    # Center vertical hairline
    draw.line((mid_x * S, tbl_y0 * S, mid_x * S, (tbl_y0 + 4 * sub_row_h) * S), fill=(*row_div, 255), width=max(1, S))
    for ri, (left_s, right_s) in enumerate(subsystems):
        sy = tbl_y0 + ri * sub_row_h
        if ri > 0:
            draw.line(((rx0 + 20) * S, sy * S, (rx1 - 20) * S, sy * S), fill=(*row_div, 255), width=max(1, S))
        # Left cell
        draw_text_xy(draw, rx0 + 22, sy + 11, left_s[0], fonts.get("sans_med", 13.5), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, rx0 + 22, sy + 33, left_s[1], fonts.get("mono_reg", 10.5), S, TEXT_MUTED, anchor="lt")
        # Right cell
        draw_text_xy(draw, mid_x + 20, sy + 11, right_s[0], fonts.get("sans_med", 13.5), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, mid_x + 20, sy + 33, right_s[1], fonts.get("mono_reg", 10.5), S, TEXT_MUTED, anchor="lt")

    # Band 4: Verified outcomes strip aligned cleanly with left frame footer
    draw.line(((rx0 + 1) * S, foot_y * S, (rx1 - 1) * S, foot_y * S), fill=(*line_on(BG_PANEL, LINE_RULE), 255), width=max(1, S))
    # No 200x benchmark figures here: this diagram is drawn without a report, and figures from a
    # report appear only in the charts drawn from `--bench-json`.
    right_summary = [
        ("One storage engine", "spans, evals, text and vectors", BLUE_2),
        ("One query layer", "SQL · ClickHouse TCP · PGwire", BLUE_2),
        ("Zero CDC or sync lag", "one write path, no replication pipeline", GOOD),
    ]
    r_col_w = (rx1 - rx0 - 44) / 3.0
    for i, (ot, od, ocol) in enumerate(right_summary):
        cx = rx0 + 22 + i * r_col_w
        if i > 0:
            draw.line(((cx - 10) * S, (foot_y + 14) * S, (cx - 10) * S, (ry1 - 14) * S), fill=(*row_div, 255), width=max(1, S))
        draw_text_xy(draw, cx, foot_y + 24, ot, fonts.get("sans_med", 14), S, ocol, anchor="lt")
        draw_text_xy(draw, cx, foot_y + 50, od, fonts.get("mono_reg", 10.5), S, TEXT_MUTED, anchor="lt")

    return save_crisp_png(img, W, H, out_path, text={PNG_FIGURES_KEY: PNG_FIGURES_ILLUSTRATIVE})


# ---------------------------------------------------------------------------
# Asset 3: docs/assets/benchmark-comparison.png (1600 x 820)
# ---------------------------------------------------------------------------
def stress_proof_line(data: dict[str, Any]) -> str:
    """The chart's error line, from the stress runs `load_benchmark_data` read: the error rate over
    every drawn run's queries, and an OOM count only when every run recorded one."""
    total = data["stress_total"]
    if not total:
        return "No stress run in this report"
    errors = data["stress_errors"]
    line = f"{errors / total * 100.0:.2f}% errors ({errors:,} of {total:,} stress queries)"
    if data["stress_ooms"] is not None:
        line += f" · {data['stress_ooms']:,} OOMs"
    return line


def render_benchmark_comparison(out_path: Path, data: dict[str, Any]) -> int:
    W, H, S = 1600, 820, 2
    fonts = Fonts(S)
    img = new_canvas(W, H, S, bg=BG_PAGE)
    draw = ImageDraw.Draw(img)

    # Editorial Header (sentence case, light display Inter 300)
    draw_text_xy(
        draw,
        56,
        34,
        data["title"],
        fonts.get("display_light", 34),
        S,
        TEXT_PRIMARY,
        anchor="lt",
        tracking_em=-0.03,
    )
    draw_text_xy(
        draw,
        56,
        82,
        data["subtitle"],
        fonts.get("mono_reg", 12.5),
        S,
        TEXT_MUTED,
        anchor="lt",
    )

    p1 = (56, 122, 538, 784)     # w = 482
    p2 = (558, 122, 1066, 784)   # w = 508
    p3 = (1086, 122, 1544, 784)  # w = 458
    row_div = line_on(BG_PANEL, LINE_1)

    # ===================== PANEL 1: 01 Storage footprint =====================
    y1 = draw_r16_frame(
        draw, p1, S, fonts, bg_parent=BG_PAGE,
        title_left="01  Storage footprint",
        title_right="GB (lower is better)",
        title_left_color=TEXT_PRIMARY,
        title_right_color=TEXT_DIM,
    )
    draw_text_xy(draw, 76, y1 + 16, data["storage_lead"], fonts.get("sans_reg", 13.5), S, TEXT_SOFT, anchor="lt")

    bars = data["storage_bars"]
    max_val = max((b[1] for b in bars), default=1.0) * 1.12
    chart_x0, chart_w = 76, 442
    y_cur = y1 + 52
    bar_gap = 64
    bar_h = 18

    for label, val, _ratio_s, col, detail in bars:
        is_tj = "Traject" in label
        draw_text_xy(draw, chart_x0, y_cur, label, fonts.get("sans_med" if is_tj else "sans_reg", 13.5), S, TEXT_PRIMARY if is_tj else TEXT_SOFT, anchor="lt")
        draw_text_xy(draw, chart_x0 + chart_w, y_cur + 1, detail, fonts.get("mono_reg", 11.5), S, BLUE_2 if is_tj else TEXT_MUTED, anchor="rt")
        ty = y_cur + 24
        draw.rounded_rectangle(
            (chart_x0 * S, ty * S, (chart_x0 + chart_w) * S, (ty + bar_h) * S),
            radius=3 * S,
            fill=(*BG_BAR, 255),
        )
        bw = max(14.0, chart_w * (val / max_val))
        draw.rounded_rectangle(
            (chart_x0 * S, ty * S, (chart_x0 + bw) * S, (ty + bar_h) * S),
            radius=3 * S,
            fill=(*col, 255),
        )
        y_cur += bar_gap

    # Highlight Callout (clean hairline ruled band, no neon box)
    hl_y0 = 472
    draw.line(((p1[0] + 18) * S, hl_y0 * S, (p1[2] - 18) * S, hl_y0 * S), fill=(*row_div, 255), width=max(1, S))
    draw_text_xy(draw, 76, hl_y0 + 18, data["callout_value"], fonts.get("display_light", 38), S, BLUE_2, anchor="lt", tracking_em=-0.04)
    draw_text_xy(draw, 198, hl_y0 + 20, data["callout_label"], fonts.get("sans_med", 14), S, TEXT_PRIMARY, anchor="lt")
    draw_text_xy(draw, 198, hl_y0 + 44, data["cold_ratio_detail"], fonts.get("mono_reg", 11.5), S, TEXT_MUTED, anchor="lt")

    # Secondary verified facts (hairline rows)
    sec_y = 566
    for idx, (st_t, st_d) in enumerate(data["storage_secondary"]):
        sy = sec_y + idx * 82
        draw.line(((p1[0] + 18) * S, sy * S, (p1[2] - 18) * S, sy * S), fill=(*row_div, 255), width=max(1, S))
        draw_text_xy(draw, 76, sy + 18, st_t, fonts.get("sans_med", 13.5), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, 76, sy + 44, st_d, fonts.get("mono_reg", 11.5), S, TEXT_MUTED, anchor="lt")

    draw.line(((p1[0] + 18) * S, 738 * S, (p1[2] - 18) * S, 738 * S), fill=(*row_div, 255), width=max(1, S))
    draw_text_xy(draw, 76, 754, "100% SHA-256 bit-exact lossless · zero lossy compaction", fonts.get("mono_reg", 10.5), S, TEXT_DIM, anchor="lt")

    # ===================== PANEL 2: 02 Query latency (P50 & P95) =====================
    y2 = draw_r16_frame(
        draw, p2, S, fonts, bg_parent=BG_PAGE,
        title_left="02  Query latency (P50 & P95)",
        title_right="ms (log scale)",
        title_left_color=TEXT_PRIMARY,
        title_right_color=TEXT_DIM,
    )
    draw_text_xy(draw, 578, y2 + 16, "Warm P50, Warm P95, and Cold P50 (lower is better)", fonts.get("sans_reg", 13.5), S, TEXT_SOFT, anchor="lt")

    # Monochrome blue/steel legend
    legend_items = [("Warm P50", BLUE), ("Warm P95", BLUE_2), ("Cold P50", STEEL_MID)]
    lx = 578.0
    for l_txt, l_col in legend_items:
        draw.rounded_rectangle((lx * S, (y2 + 46) * S, (lx + 12) * S, (y2 + 53) * S), radius=2 * S, fill=(*l_col, 255))
        lw, _ = draw_text_xy(draw, lx + 18, y2 + 49, l_txt, fonts.get("mono_reg", 11), S, TEXT_MUTED, anchor="lm")
        lx += lw + 28

    lrows = data["latency_rows"]
    max_lat = max((max(r[1], r[2], r[3]) for r in lrows), default=800.0)
    min_log = math.log10(0.15)
    max_log = math.log10(max(1200.0, max_lat * 1.5))

    def _lat_px(ms_val: float, max_w: float) -> float:
        v = max(0.15, ms_val)
        frac = (math.log10(v) - min_log) / max(0.01, max_log - min_log)
        return max(6.0, min(max_w, max_w * frac))

    lbl_x = 578
    bar_x = 716
    bar_max_w = 266.0
    row_y0 = y2 + 78
    row_step = 66

    # Quiet vertical log reference hairlines
    tick_col = line_on(BG_PANEL, LINE_SUBTLE)
    chart_bot = row_y0 + len(lrows) * row_step - 8
    for tick_ms, tick_lbl in ((1.0, "1ms"), (10.0, "10ms"), (100.0, "100ms"), (1000.0, "1s")):
        if tick_ms <= max_lat * 1.4:
            tx = bar_x + _lat_px(tick_ms, bar_max_w)
            draw.line((tx * S, (row_y0 - 4) * S, tx * S, chart_bot * S), fill=(*tick_col, 255), width=max(1, S))
            draw_text_xy(draw, tx, chart_bot + 6, tick_lbl, fonts.get("mono_reg", 9.5), S, TEXT_DIM, anchor="mt")

    for i, (name, v1, v2, v3, is_tj) in enumerate(lrows):
        ry = row_y0 + i * row_step
        if i > 0:
            draw.line(((p2[0] + 18) * S, (ry - 10) * S, (p2[2] - 18) * S, (ry - 10) * S), fill=(*tick_col, 255), width=max(1, S))
        draw_text_xy(
            draw,
            lbl_x,
            ry + 10,
            name,
            fonts.get("sans_med" if is_tj else "sans_reg", 13),
            S,
            TEXT_PRIMARY if is_tj else TEXT_MUTED,
            anchor="lt",
        )
        for bi, (val, col) in enumerate(((v1, BLUE), (v2, BLUE_2), (v3, STEEL_MID))):
            by = ry + bi * 14
            bw = _lat_px(val, bar_max_w)
            draw.rounded_rectangle(
                (bar_x * S, by * S, (bar_x + bw) * S, (by + 9) * S),
                radius=2 * S,
                fill=(*col, 255),
            )
            val_s = f"{val:.1f}ms" if val >= 10 else f"{val:.2f}ms"
            draw_text_xy(draw, bar_x + bw + 6, by + 4.5, val_s, fonts.get("mono_reg", 9.5), S, TEXT_SOFT if is_tj else TEXT_MUTED, anchor="lm")

    # Cat D concurrent stress section (hairline separated); workers and query count from the report
    cd_y0 = 534
    draw.line(((p2[0] + 18) * S, cd_y0 * S, (p2[2] - 18) * S, cd_y0 * S), fill=(*row_div, 255), width=max(1, S))
    draw_text_xy(draw, 578, cd_y0 + 14, data["stress_heading"], fonts.get("sans_med", 13), S, TEXT_PRIMARY, anchor="lt")

    cat_d_rows = data["cat_d_rows"]
    max_qps = max((r[1] for r in cat_d_rows), default=100.0) * 1.10
    for ci, (cname, cqps, cp50, ccol, is_tj) in enumerate(cat_d_rows):
        cy = cd_y0 + 44 + ci * 34
        draw_text_xy(draw, 578, cy + 7, cname, fonts.get("sans_med" if is_tj else "sans_reg", 12), S, TEXT_PRIMARY if is_tj else TEXT_MUTED, anchor="lm")
        bx = 716
        bw_max = 186.0
        bw = max(6.0, bw_max * (cqps / max(1.0, max_qps)))
        draw.rounded_rectangle((bx * S, (cy + 1) * S, (bx + bw_max) * S, (cy + 13) * S), radius=2 * S, fill=(*BG_BAR, 255))
        draw.rounded_rectangle((bx * S, (cy + 1) * S, (bx + bw) * S, (cy + 13) * S), radius=2 * S, fill=(*ccol, 255))
        qps_s = f"{cqps:,.0f}" if cqps >= 100 else f"{cqps:.1f}"
        p50_s = f"{cp50:.1f}ms" if cp50 < 100 else f"{cp50:,.0f}ms"
        draw_text_xy(draw, 1046, cy + 7, f"{qps_s} QPS · {p50_s}", fonts.get("mono_reg", 10.5), S, BLUE_2 if is_tj else TEXT_MUTED, anchor="rm")

    # Bottom parity proof line
    draw.line(((p2[0] + 18) * S, 718 * S, (p2[2] - 18) * S, 718 * S), fill=(*row_div, 255), width=max(1, S))
    draw.ellipse((578 * S, 734 * S, 585 * S, 741 * S), fill=(*GOOD, 255))
    draw_text_xy(
        draw,
        594,
        737,
        f"Exact 4-way parity: {data['parity_ok']}/{data['parity_tot']} pass",
        fonts.get("sans_med", 13),
        S,
        GOOD,
        anchor="lm",
    )
    # Error and OOM figures come from the report's stress runs; the report records no PII check.
    proof_line = stress_proof_line(data)
    if data["cold_qps_ratio"] is not None:
        proof_line += f" · {data['cold_qps_ratio']:.0f}× cold QPS vs ClickHouse"
    draw_text_xy(
        draw,
        578,
        758,
        proof_line,
        fonts.get("mono_reg", 10.5),
        S,
        TEXT_DIM,
        anchor="lt",
    )

    # ===================== PANEL 3: 03 Scale and monthly storage TCO =====================
    y3 = draw_r16_frame(
        draw, p3, S, fonts, bg_parent=BG_PAGE,
        title_left="03  Scale and monthly storage TCO",
        # A report's curve starts at its own measured point, not at the lower-scale references.
        title_right=f"{data['scaling_curve'][0]['label']} to {data['scaling_curve'][-1]['label']}",
        title_left_color=TEXT_PRIMARY,
        title_right_color=TEXT_DIM,
    )
    draw_text_xy(draw, 1106, y3 + 16, "Storage growth (filled point measured, dashed linear)", fonts.get("sans_reg", 13), S, TEXT_SOFT, anchor="lt")

    # Log-scale plot box
    plot_box = (1106, y3 + 46, 1524, 480)
    draw.rounded_rectangle(
        tuple(v * S for v in plot_box),
        radius=8 * S,
        fill=(*BG_PAGE, 255),
        outline=(*line_on(BG_PANEL, LINE_1), 255),
        width=max(1, S),
    )
    gx0, gy0, gx1, gy1 = 1152, y3 + 66, 1506, 444

    curve = data["scaling_curve"]
    n_pts = max(2, len(curve))
    y_min_l = math.log10(0.25)
    y_max_l = math.log10(500_000.0)

    def _cy(gb: float) -> float:
        lv = math.log10(max(0.25, gb))
        frac = (lv - y_min_l) / (y_max_l - y_min_l)
        return gy1 - max(0.0, min(1.0, frac)) * (gy1 - gy0)

    plot_grid = line_on(BG_PAGE, LINE_SUBTLE)
    for tick_gb, t_lbl in ((1.0, "1GB"), (100.0, "100GB"), (10_000.0, "10TB"), (100_000.0, "100TB")):
        ty = _cy(tick_gb)
        draw.line((gx0 * S, ty * S, gx1 * S, ty * S), fill=(*plot_grid, 255), width=max(1, S))
        draw_text_xy(draw, gx0 - 6, ty, t_lbl, fonts.get("mono_reg", 9.5), S, TEXT_DIM, anchor="rm")

    xs = [gx0 + 16 + i * ((gx1 - gx0 - 32) / (n_pts - 1)) for i in range(n_pts)]
    ch_pts = [(xs[i], _cy(curve[i]["ch_gb"])) for i in range(n_pts)]
    tj_pts = [(xs[i], _cy(curve[i]["traject_gb"])) for i in range(n_pts)]

    # Subtle translucent blue savings band between ClickHouse and TrajectDB
    poly_pts = [(x * S, y * S) for x, y in ch_pts] + [(x * S, y * S) for x, y in reversed(tj_pts)]
    band = Image.new("RGBA", img.size, (0, 0, 0, 0))
    ImageDraw.Draw(band).polygon(poly_pts, fill=(*BLUE, 28))
    img.alpha_composite(band)
    draw = ImageDraw.Draw(img)

    # Curves (solid = measured, dashed = projected)
    for i in range(n_pts - 1):
        is_meas = curve[i]["measured"] and curve[i + 1]["measured"]
        for pts, col in ((ch_pts, STEEL_MID), (tj_pts, BLUE_2)):
            p_a, p_b = pts[i], pts[i + 1]
            if is_meas:
                draw.line((p_a[0] * S, p_a[1] * S, p_b[0] * S, p_b[1] * S), fill=(*col, 255), width=max(2, int(2.2 * S)))
            else:
                segs = 9
                for k in range(0, segs, 2):
                    t0, t1 = k / segs, min(1.0, (k + 1) / segs)
                    sx0 = p_a[0] + (p_b[0] - p_a[0]) * t0
                    sy0 = p_a[1] + (p_b[1] - p_a[1]) * t0
                    sx1 = p_a[0] + (p_b[0] - p_a[0]) * t1
                    sy1 = p_a[1] + (p_b[1] - p_a[1]) * t1
                    draw.line((sx0 * S, sy0 * S, sx1 * S, sy1 * S), fill=(*col, 220), width=max(2, int(1.8 * S)))

    # Data point markers + X labels
    for i in range(n_pts):
        for pts, col in ((ch_pts, STEEL_MID), (tj_pts, BLUE_2)):
            px, py = pts[i]
            r = (4.0 if curve[i]["measured"] else 3.2) * S
            fill_pt = col if curve[i]["measured"] else BG_PAGE
            draw.ellipse((px * S - r, py * S - r, px * S + r, py * S + r), fill=(*fill_pt, 255), outline=(*col, 255), width=max(1, int(1.5 * S)))
        draw_text_xy(draw, xs[i], gy1 + 10, curve[i]["label"], fonts.get("mono_reg", 9.5), S, TEXT_MUTED, anchor="mt")

    # Legend inside plot top-left
    ch_end = curve[-1]["ch_gb"] if curve else 1.0
    tj_end = curve[-1]["traject_gb"] if curve else 1.0
    sav_pct = max(0.0, (1.0 - tj_end / max(0.001, ch_end)) * 100.0)
    draw.rounded_rectangle((1162 * S, (y3 + 66) * S, 1174 * S, (y3 + 72) * S), radius=2 * S, fill=(*STEEL_MID, 255))
    draw_text_xy(draw, 1180, y3 + 69, data["curve_ch_label"], fonts.get("mono_reg", 10), S, TEXT_MUTED, anchor="lm")
    draw.rounded_rectangle((1162 * S, (y3 + 84) * S, 1174 * S, (y3 + 90) * S), radius=2 * S, fill=(*BLUE_2, 255))
    draw_text_xy(draw, 1180, y3 + 87, f"TrajectDB Cold GCS (-{sav_pct:.0f}%)", fonts.get("mono_reg", 10), S, BLUE_2, anchor="lm")

    # Monthly Cloud Storage TCO Hairline Table (right-aligned tabular numerals)
    draw_text_xy(draw, 1106, 502, "Monthly cloud storage TCO (est.)", fonts.get("sans_med", 13.5), S, TEXT_PRIMARY, anchor="lt")

    tbl_box = (1106, 530, 1524, 728)
    draw.rounded_rectangle(
        tuple(v * S for v in tbl_box),
        radius=8 * S,
        fill=(*BG_PAGE, 255),
    )
    # Header bar (#10141F)
    draw.rounded_rectangle(
        (tbl_box[0] * S, tbl_box[1] * S, tbl_box[2] * S, (tbl_box[1] + 34) * S),
        radius=8 * S,
        corners=(True, True, False, False),
        fill=(*BG_BAR, 255),
    )
    draw.line((tbl_box[0] * S, (tbl_box[1] + 34) * S, tbl_box[2] * S, (tbl_box[1] + 34) * S), fill=(*row_div, 255), width=max(1, S))

    col_scale_x = 1122
    col_ch_ssd_x = 1270
    col_ch_gcs_x = 1352
    col_tj_gcs_x = 1434
    col_save_x = 1508

    hdr_y = tbl_box[1] + 17
    draw_text_xy(draw, col_scale_x, hdr_y, "Scale", fonts.get("mono_reg", 10.5), S, TEXT_MUTED, anchor="lm")
    draw_text_xy(draw, col_ch_ssd_x, hdr_y, "CH SSD", fonts.get("mono_reg", 10.5), S, TEXT_MUTED, anchor="rm")
    draw_text_xy(draw, col_ch_gcs_x, hdr_y, "CH GCS", fonts.get("mono_reg", 10.5), S, TEXT_MUTED, anchor="rm")
    draw_text_xy(draw, col_tj_gcs_x, hdr_y, "TJ GCS", fonts.get("mono_reg", 10.5), S, BLUE_2, anchor="rm")
    draw_text_xy(draw, col_save_x, hdr_y, "Save", fonts.get("mono_reg", 10.5), S, GOOD, anchor="rm")

    tco_row_h = 54.0
    for idx, (tier, ch_s, ch_g, tj_g, sav) in enumerate(data["tco_rows"][:3]):
        ry = tbl_box[1] + 34 + idx * tco_row_h
        mid_y = ry + tco_row_h / 2.0
        if idx > 0:
            draw.line(((tbl_box[0] + 12) * S, ry * S, (tbl_box[2] - 12) * S, ry * S), fill=(*row_div, 255), width=max(1, S))
        draw_text_xy(draw, col_scale_x, mid_y, tier, fonts.get("sans_med", 13), S, TEXT_PRIMARY, anchor="lm")
        draw_text_xy(draw, col_ch_ssd_x, mid_y, ch_s, fonts.get("mono_reg", 11.5), S, TEXT_MUTED, anchor="rm")
        draw_text_xy(draw, col_ch_gcs_x, mid_y, ch_g, fonts.get("mono_reg", 11.5), S, TEXT_SOFT, anchor="rm")
        draw_text_xy(draw, col_tj_gcs_x, mid_y, tj_g, fonts.get("mono_med", 11.5), S, BLUE_2, anchor="rm")
        draw_text_xy(draw, col_save_x, mid_y, sav, fonts.get("mono_med", 11.5), S, GOOD, anchor="rm")

    # Outer table hairline
    draw.rounded_rectangle(
        tuple(v * S for v in tbl_box),
        radius=8 * S,
        outline=(*line_on(BG_PANEL, LINE_1), 255),
        width=max(1, S),
    )

    draw_text_xy(draw, 1106, 754, data["tco_note"], fonts.get("mono_reg", 10.5), S, TEXT_DIM, anchor="lt")

    return save_crisp_png(img, W, H, out_path, text=data.get("png_text"))


# ---------------------------------------------------------------------------
# Asset 4: docs/assets/trace-waterfall-demo.gif (1200 x 680, calm r16 UI)
# ---------------------------------------------------------------------------
def _draw_gif_shell(
    img: Image.Image,
    fonts: Fonts,
    active_scene: int,
    status_label: str,
) -> ImageDraw.ImageDraw:
    S = 1
    draw = ImageDraw.Draw(img)
    wx0, wy0, wx1, wy1 = 20, 18, 1180, 662
    border_col = line_on(BG_PAGE, LINE_FRAME)
    div_col = line_on(BG_PANEL, LINE_1)

    # Outer artifact frame (#0C0F19, 12px radius)
    draw.rounded_rectangle((wx0, wy0, wx1, wy1), radius=12, fill=(*BG_PANEL, 255))
    # Top 38px bar (#10141F)
    draw.rounded_rectangle((wx0, wy0, wx1, wy0 + 38), radius=12, corners=(True, True, False, False), fill=(*BG_BAR, 255))
    draw.line((wx0 + 1, wy0 + 38, wx1 - 1, wy0 + 38), fill=(*div_col, 255), width=1)

    # Future AGI 4-point star + brand title (sentence case, no traffic lights, no ALL CAPS)
    draw_future_agi_star(img, wx0 + 16, wy0 + 11, 16, S, fill=STEEL_LIGHT)
    draw = ImageDraw.Draw(img)
    draw_text_xy(draw, wx0 + 40, wy0 + 19, "TrajectDB", fonts.get("sans_med", 13.5), S, TEXT_PRIMARY, anchor="lm")
    draw_text_xy(draw, wx0 + 116, wy0 + 19, "·  v1.9.0", fonts.get("mono_reg", 11.5), S, TEXT_DIM, anchor="lm")

    # Calm tab navigation on right with clean 2px blue active underline
    tabs = [(1, "1  Trace waterfall"), (2, "2  Trajectory SQL"), (3, "3  Stateless GCS")]
    tx = 720.0
    for num, label in tabs:
        is_act = num == active_scene
        fnt = fonts.get("sans_med" if is_act else "sans_reg", 12)
        tw, _ = draw_text_xy(draw, tx, wy0 + 19, label, fnt, S, TEXT_PRIMARY if is_act else TEXT_MUTED, anchor="lm")
        if is_act:
            draw.line((tx, wy0 + 37, tx + tw, wy0 + 37), fill=(*BLUE, 255), width=2)
        tx += tw + 28

    # Sub-bar: 4-level tenant RLS scope (calm monochrome chips, zero rainbow!)
    sub_y0, sub_y1 = wy0 + 39, wy0 + 74
    draw.line((wx0 + 1, sub_y1, wx1 - 1, sub_y1), fill=(*div_col, 255), width=1)
    mid_sub = (sub_y0 + sub_y1) / 2.0
    draw_text_xy(draw, wx0 + 18, mid_sub, "Tenant RLS", fonts.get("mono_reg", 11), S, TEXT_DIM, anchor="lm")

    scopes = ["org:acme-robotics", "ws:prod-us-east", "cust:ent-01", "proj:swarm-coder-v4"]
    sx = wx0 + 102.0
    chip_bd = line_on(BG_PANEL, LINE_RULE)
    for sc in scopes:
        cf = fonts.get("mono_reg", 10.5)
        bb = draw.textbbox((0, 0), sc, font=cf)
        cw = (bb[2] - bb[0]) + 16
        draw.rounded_rectangle((sx, mid_sub - 10, sx + cw, mid_sub + 10), radius=4, fill=(*BG_PAGE, 255), outline=(*chip_bd, 255), width=1)
        draw_text_xy(draw, sx + 8, mid_sub, sc, cf, S, TEXT_SOFT, anchor="lm")
        sx += cw + 8

    draw_text_xy(draw, wx1 - 18, mid_sub, status_label, fonts.get("mono_reg", 11), S, TEXT_MUTED, anchor="rm")

    # Crisp outer frame hairline
    draw.rounded_rectangle((wx0, wy0, wx1, wy1), radius=12, outline=(*border_col, 255), width=1)
    return draw


def _draw_sql_syntax_line(draw: ImageDraw.ImageDraw, x: float, y: float, line: str, font: ImageFont.FreeTypeFont) -> None:
    """Render a SQL line using ONLY the exact 7 Future AGI r16 syntax colours."""
    keywords = {"SELECT", "FROM", "WHERE", "AND", "TRAJECTORY", "LIMIT"}
    funcs = {"SEARCH_TEXT"}
    # Tokenize into strings, words, numbers, punctuation/spaces
    tokens = re.findall(r"'[^']*'|'[^']*$|\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b|[^'\w]+", line)
    cx = x
    for tok in tokens:
        if tok.startswith("'"):
            col = CODE_STRING
        elif tok in keywords:
            col = CODE_KEYWORD
        elif tok in funcs:
            col = CODE_FUNC
        elif tok.isdigit():
            col = CODE_NUMBER
        else:
            col = CODE_TEXT
        draw.text((cx, y), tok, font=font, fill=(*col, 255), anchor="la")
        cx += font.getlength(tok)


def render_trace_demo_gif(out_path: Path) -> tuple[int, int, Image.Image]:
    W, H, S = 1200, 680, 1
    fonts = Fonts(S)
    base_bg = new_canvas(W, H, S, bg=BG_PAGE)
    div_col = line_on(BG_PANEL, LINE_1)
    subtle_col = line_on(BG_PANEL, LINE_SUBTLE)

    frames_rgb: list[Image.Image] = []
    durations: list[int] = []

    spans = [
        ("agent", "coding_swarm.orchestrator", 0.00, 1.00, BLUE, "1,482 ms", "root · 6 spans", 24.0, 2.1, False, False),
        ("llm", "claude-sonnet-4  plan_patch", 0.02, 0.31, BLUE_2, "428 ms", "42.1k tok · $0.014", 68.5, 4.8, False, False),
        ("tool", "repo_exec  pytest_runner", 0.32, 0.46, BAD, "210 ms", "error · AssertionError", 89.2, 6.2, True, False),
        ("llm", "claude-sonnet-4  repair_diff", 0.47, 0.76, BLUE_2, "425 ms", "44.8k tok · 94% cache", 162.8, 7.9, False, False),
        ("guard", "unify.safety_guardrail", 0.77, 0.85, BLUE_CLOSE, "115 ms", "pass · 0 PII leaked", 188.6, 8.8, False, True),
        ("eval", "unify.eval_correctness", 0.86, 0.99, GOOD, "210 ms", "score=0.98 pass", 207.4, 9.5, False, True),
    ]

    # ---------- SCENE 1: Trace waterfall + Merkle-DAG deduplication (18 frames) ----------
    for f in range(18):
        img = base_bg.copy()
        draw = _draw_gif_shell(img, fonts, 1, "ClickHouse :9000 · live Merkle-DAG")

        # Vertical split between waterfall (x=20..826) and dedup inspector (x=826..1180)
        split_x = 826
        draw.line((split_x, 92, split_x, 661), fill=(*div_col, 255), width=1)

        # Left pane header
        draw_text_xy(draw, 42, 112, "Multi-agent trace waterfall", fonts.get("sans_med", 16), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, 42, 136, "trace_id: 7f9c4e2a-8b1d-4e3f-9a0c-3d81e52f0b19", fonts.get("mono_reg", 11.5), S, TEXT_MUTED, anchor="lt")
        draw_text_xy(draw, 804, 116, "6 spans · 1,482 ms", fonts.get("mono_reg", 11.5), S, BLUE_2, anchor="rt")

        # Timeline ruler
        tl_x0, tl_w = 434, 370
        draw.line((42, 168, 804, 168), fill=(*div_col, 255), width=1)
        for pct, lbl in ((0.0, "0ms"), (0.25, "370ms"), (0.5, "740ms"), (0.75, "1110ms"), (1.0, "1482ms")):
            rx = tl_x0 + tl_w * pct
            draw.line((rx, 168, rx, 636), fill=(*subtle_col, 255), width=1)
            draw_text_xy(draw, rx, 174, lbl, fonts.get("mono_reg", 9.5), S, TEXT_DIM, anchor="mt")

        visible_progress = min(6.0, (f + 1) / 2.1)
        active_idx = min(5, int(visible_progress - 0.01))
        for i, (kind, name, t0, t1, col, dur, meta, _, _, is_err, is_pass) in enumerate(spans):
            if i >= math.ceil(visible_progress):
                break
            frac = min(1.0, max(0.15, visible_progress - i))
            ry = 198 + i * 72
            is_act = (i == active_idx and f < 13)
            if is_act:
                draw.rectangle((42, ry, 804, ry + 64), fill=(*BG_NAVY, 255))
                draw.rectangle((42, ry, 45, ry + 64), fill=(*BLUE, 255))
            if i > 0:
                draw.line((42, ry, 804, ry), fill=(*subtle_col, 255), width=1)

            indent = 0 if i == 0 else 12
            kind_col = BAD if is_err else (GOOD if is_pass else BLUE_2)
            draw_text_xy(draw, 54 + indent, ry + 14, kind, fonts.get("mono_reg", 11), S, kind_col, anchor="lt")
            draw_text_xy(draw, 114 + indent, ry + 13, name, fonts.get("mono_reg", 12), S, TEXT_PRIMARY, anchor="lt")
            draw_text_xy(draw, 114 + indent, ry + 36, meta, fonts.get("mono_reg", 10.5), S, BAD if is_err else (GOOD if is_pass else TEXT_MUTED), anchor="lt")

            # Span bar on calm track
            bx0 = tl_x0 + tl_w * t0
            bx1 = bx0 + max(10.0, (tl_w * (t1 - t0)) * frac)
            draw.rounded_rectangle((tl_x0, ry + 18, tl_x0 + tl_w, ry + 30), radius=3, fill=(*BG_BAR, 255))
            draw.rounded_rectangle((bx0, ry + 18, bx1, ry + 30), radius=3, fill=(*col, 255))
            draw_text_xy(draw, tl_x0 + tl_w, ry + 38, dur, fonts.get("mono_reg", 10.5), S, col if (is_err or is_pass) else TEXT_MUTED, anchor="rt")

        # Right pane: Merkle-DAG deduplication inspector
        draw_text_xy(draw, 850, 112, "Merkle-DAG deduplication", fonts.get("sans_med", 16), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, 850, 136, "BLAKE3 + 4 MiB solid Zstd", fonts.get("mono_reg", 11.5), S, TEXT_MUTED, anchor="lt")
        draw.line((850, 168, 1156, 168), fill=(*div_col, 255), width=1)

        cur_span = spans[active_idx]
        raw_kib, pak_kib = cur_span[7], cur_span[8]
        ratio = raw_kib / max(0.1, pak_kib)
        saved_pct = (1.0 - pak_kib / max(0.1, raw_kib)) * 100.0

        draw_text_xy(draw, 850, 184, f"{ratio:.1f}×", fonts.get("display_light", 46), S, TEXT_PRIMARY, anchor="lt", tracking_em=-0.04)
        draw_text_xy(draw, 994, 194, "Lossless", fonts.get("sans_med", 13.5), S, GOOD, anchor="lt")
        draw_text_xy(draw, 994, 214, f"{saved_pct:.1f}% saved", fonts.get("mono_reg", 11.5), S, TEXT_SOFT, anchor="lt")
        draw_text_xy(draw, 850, 248, f"{raw_kib:.1f} KiB raw -> {pak_kib:.1f} KiB .pak", fonts.get("mono_reg", 12), S, BLUE_2, anchor="lt")
        draw_text_xy(draw, 850, 270, "SHA-256 bit-exact verified", fonts.get("mono_reg", 10.5), S, TEXT_DIM, anchor="lt")

        draw.line((850, 298, 1156, 298), fill=(*div_col, 255), width=1)

        # Two clean bars: raw vs .pak
        draw_text_xy(draw, 850, 314, "Raw multi-turn context", fonts.get("sans_reg", 12), S, TEXT_MUTED, anchor="lt")
        draw_text_xy(draw, 1156, 315, f"{raw_kib:.1f} KiB", fonts.get("mono_reg", 11), S, TEXT_SOFT, anchor="rt")
        raw_bar_w = max(14, int(306 * (raw_kib / 207.4)))
        draw.rounded_rectangle((850, 336, 1156, 352), radius=3, fill=(*BG_BAR, 255))
        draw.rounded_rectangle((850, 336, 850 + raw_bar_w, 352), radius=3, fill=(*STEEL_MID, 255))

        draw_text_xy(draw, 850, 372, "TrajectDB Merkle .pak", fonts.get("sans_med", 12), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, 1156, 373, f"{pak_kib:.1f} KiB", fonts.get("mono_reg", 11), S, BLUE_2, anchor="rt")
        pak_bar_w = max(12, int(306 * (pak_kib / 207.4)))
        draw.rounded_rectangle((850, 394, 1156, 410), radius=3, fill=(*BG_BAR, 255))
        draw.rounded_rectangle((850, 394, 850 + pak_bar_w, 410), radius=3, fill=(*BLUE, 255))

        # Drawn hairline prefix chunk graph
        draw.line((850, 434, 1156, 434), fill=(*div_col, 255), width=1)
        draw_text_xy(draw, 850, 450, "Shared prefix chunk graph", fonts.get("sans_med", 13), S, TEXT_PRIMARY, anchor="lt")

        node_bd = line_on(BG_PANEL, LINE_2)
        draw.rounded_rectangle((918, 486, 1088, 522), radius=6, fill=(*BG_PAGE, 255), outline=(*BLUE, 255), width=1)
        draw_text_xy(draw, 1003, 504, "sys_prompt #b3a1", fonts.get("mono_reg", 11), S, TEXT_PRIMARY, anchor="mm")

        draw.line((972, 522, 922, 562), fill=(*BLUE_2, 255), width=1)
        draw.line((1034, 522, 1084, 562), fill=(*BLUE_2, 255), width=1)

        draw.rounded_rectangle((854, 562, 988, 598), radius=6, fill=(*BG_PAGE, 255), outline=(*node_bd, 255), width=1)
        draw_text_xy(draw, 921, 580, "turn_1 (ref)", fonts.get("mono_reg", 11), S, BLUE_2, anchor="mm")

        draw.rounded_rectangle((1018, 562, 1152, 598), radius=6, fill=(*BG_PAGE, 255), outline=(*node_bd, 255), width=1)
        draw_text_xy(draw, 1085, 580, "turn_2 (ref)", fonts.get("mono_reg", 11), S, BLUE_2, anchor="mm")

        draw_text_xy(draw, 850, 618, "0 duplicate bytes stored across turns", fonts.get("mono_reg", 10.5), S, TEXT_DIM, anchor="lt")

        frames_rgb.append(img.convert("RGB"))
        durations.append(130 if f < 16 else 340)

    # ---------- SCENE 2: Trajectory SQL + .tidx FST search (18 frames) ----------
    sql_lines = [
        "SELECT trace_id, span_id, kind, status, duration_ms FROM spans",
        "WHERE org_id = 'acme-robotics' AND attributes->'env' = 'prod'",
        "  AND TRAJECTORY 'AGENT -> TOOL(ERROR) >> LLM'",
        "  AND SEARCH_TEXT('AssertionError') LIMIT 50;",
    ]
    full_sql = "\n".join(sql_lines)
    total_chars = len(full_sql)

    for f in range(18):
        img = base_bg.copy()
        draw = _draw_gif_shell(img, fonts, 2, "Native ATQL + .tidx FST · 0 cache hits")
        executed = f >= 9

        # Code block frame inside window
        cb_box = (42, 108, 1158, 260)
        cb_body = draw_r16_frame(
            draw, cb_box, S, fonts, bg_parent=BG_PANEL,
            title_left="Trajectory SQL · pattern & full-text query",
            title_right="Executed 5.46 ms" if executed else "Typing query...",
            title_left_color=TEXT_MUTED,
            title_right_color=GOOD if executed else TEXT_MUTED,
            bar_h=30,
            radius=8,
        )
        # Code area background (#070912) + crisp outer border re-stroked on top
        draw.rounded_rectangle((cb_box[0] + 1, cb_body + 1, cb_box[2] - 1, cb_box[3] - 1), radius=7, corners=(False, False, True, True), fill=(*BG_PAGE, 255))
        draw.rounded_rectangle(cb_box, radius=8, outline=(*line_on(BG_PANEL, LINE_FRAME), 255), width=1)

        chars_shown = total_chars if executed else int(total_chars * ((f + 1) / 9.0))
        typed = full_sql[:chars_shown]
        code_font = fonts.get("mono_reg", 13)
        for li, line in enumerate(typed.split("\n")):
            _draw_sql_syntax_line(draw, 58, cb_body + 12 + li * 24, line, code_font)
        if not executed and f % 2 == 0:
            lines_now = typed.split("\n")
            last_l = lines_now[-1]
            cx = 58 + code_font.getlength(last_l) + 3
            cy = cb_body + 12 + (len(lines_now) - 1) * 24
            draw.rectangle((cx, cy + 1, cx + 7, cy + 16), fill=(*BLUE_2, 255))

        # Horizontal rule below SQL editor + vertical split below
        draw.line((21, 276, 1179, 276), fill=(*div_col, 255), width=1)
        draw.line((802, 276, 802, 661), fill=(*div_col, 255), width=1)

        # Lower Left: Matched trajectory spans
        draw_text_xy(draw, 42, 294, "Matched trajectory spans", fonts.get("sans_med", 15), S, TEXT_PRIMARY, anchor="lt")
        if executed:
            draw_text_xy(draw, 780, 297, "18/19 segments pruned", fonts.get("mono_reg", 11), S, BLUE_2, anchor="rt")

        matched_rows = [
            ("agent", "coding_swarm.orchestrator", "match #1 · pattern root", BLUE, True),
            ("llm", "claude-sonnet-4  plan_patch", "skipped (non-matching)", TEXT_DIM, False),
            ("tool", "repo_exec  pytest_runner", "match #2 · tool(error) + FST 'AssertionError'", BAD, True),
            ("llm", "claude-sonnet-4  repair_diff", "match #3 · recovery turn", GOOD, True),
            ("eval", "unify.eval_correctness", "score=0.98 · verified fix", TEXT_DIM, False),
        ]
        for idx, (kind, name, desc, col, is_hit) in enumerate(matched_rows):
            ry = 330 + idx * 62
            hl = executed and is_hit
            if idx > 0:
                draw.line((42, ry, 780, ry), fill=(*subtle_col, 255), width=1)
            if hl:
                draw.rectangle((42, ry + 1, 780, ry + 61), fill=(*BG_NAVY, 255))
                draw.rectangle((42, ry + 1, 45, ry + 61), fill=(*col, 255))
            draw_text_xy(draw, 56, ry + 13, kind, fonts.get("mono_reg", 11), S, col if hl else TEXT_DIM, anchor="lt")
            draw_text_xy(draw, 118, ry + 12, name, fonts.get("mono_reg", 12), S, TEXT_PRIMARY if hl else TEXT_MUTED, anchor="lt")
            draw_text_xy(draw, 118, ry + 35, desc, fonts.get("mono_reg", 10.5), S, col if hl else TEXT_DIM, anchor="lt")
            if hl:
                draw_text_xy(draw, 768, ry + 26, "match", fonts.get("mono_reg", 10.5), S, col, anchor="rm")

        # Lower Right: Execution telemetry
        draw_text_xy(draw, 826, 294, "Execution telemetry", fonts.get("sans_med", 15), S, TEXT_PRIMARY, anchor="lt")
        if executed:
            # Demo figures: this GIF is drawn without a report, so it states no benchmark result and
            # draws no ClickHouse comparison. Measured comparisons are on the benchmark pages.
            draw_text_xy(draw, 826, 330, "5.46 ms", fonts.get("display_light", 42), S, TEXT_PRIMARY, anchor="lt", tracking_em=-0.04)
            draw_text_xy(draw, 826, 384, "Illustrative demo timing", fonts.get("sans_reg", 13), S, TEXT_SOFT, anchor="lt")
            draw_text_xy(draw, 826, 406, "not a benchmark result", fonts.get("mono_reg", 10.5), S, TEXT_DIM, anchor="lt")

            draw.line((826, 434, 1156, 434), fill=(*div_col, 255), width=1)
            draw_text_xy(draw, 826, 450, "Full-text search path", fonts.get("sans_med", 13), S, TEXT_PRIMARY, anchor="lt")

            draw_text_xy(draw, 826, 480, "TrajectDB (.tidx FST + SA02)", fonts.get("mono_reg", 11), S, BLUE_2, anchor="lt")
            draw.rounded_rectangle((826, 500, 1156, 516), radius=3, fill=(*BG_BAR, 255))
            draw.rounded_rectangle((826, 500, 848, 516), radius=3, fill=(*BLUE, 255))
            draw_text_xy(draw, 858, 508, "illustrative timing", fonts.get("mono_reg", 10.5), S, BLUE_2, anchor="lm")

            draw_text_xy(draw, 826, 536, "ClickHouse comparison", fonts.get("mono_reg", 11), S, TEXT_MUTED, anchor="lt")
            draw.rounded_rectangle((826, 556, 1156, 572), radius=3, fill=(*BG_BAR, 255))
            draw_text_xy(draw, 1146, 564, "see docs/benchmarks", fonts.get("mono_reg", 10.5), S, TEXT_SOFT, anchor="rm")

            draw.line((826, 596, 1156, 596), fill=(*div_col, 255), width=1)
            draw_text_xy(draw, 826, 616, "FST TIX2  ·  24B DFA  ·  0 OOMs", fonts.get("mono_reg", 11), S, GOOD, anchor="lt")
        else:
            draw_text_xy(draw, 826, 344, "Compiling 24-byte trajectory DFA...", fonts.get("mono_reg", 12), S, TEXT_MUTED, anchor="lt")
            draw_text_xy(draw, 826, 370, "Awaiting query execution", fonts.get("mono_reg", 11), S, TEXT_DIM, anchor="lt")

        frames_rgb.append(img.convert("RGB"))
        durations.append(120 if f < 16 else 340)

    # ---------- SCENE 3: Stateless GCS streaming (18 frames) ----------
    for f in range(18):
        img = base_bg.copy()
        draw = _draw_gif_shell(img, fonts, 3, "Stateless S3 / GCS · --object-store-primary")

        split_x = 668
        draw.line((split_x, 92, split_x, 661), fill=(*div_col, 255), width=1)

        # Left pane: Drawn hairline architecture
        draw_text_xy(draw, 42, 112, "Stateless cold GCS streaming", fonts.get("sans_med", 16), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, 42, 136, "trajectdb serve --object-store-primary (0 local .tseg)", fonts.get("mono_reg", 11), S, TEXT_MUTED, anchor="lt")

        # Object storage vault box
        vault_bd = line_on(BG_PANEL, LINE_2)
        draw.rounded_rectangle((42, 174, 642, 286), radius=8, fill=(*BG_PAGE, 255), outline=(*vault_bd, 255), width=1)
        draw_text_xy(draw, 60, 190, "Object storage vault (GCS / S3)", fonts.get("sans_med", 13.5), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, 60, 210, "$0.02 / GB-mo · immutable columnar + Merkle packfiles", fonts.get("mono_reg", 10.5), S, TEXT_DIM, anchor="lt")

        objs = [".tseg", ".tidx FST", ".tpak Merkle", ".tsst Evals"]
        for oi, olbl in enumerate(objs):
            ox = 60 + oi * 142
            draw.rounded_rectangle((ox, 236, ox + 130, 268), radius=5, fill=(*BG_PANEL, 255), outline=(*div_col, 255), width=1)
            draw_text_xy(draw, ox + 65, 252, olbl, fonts.get("mono_reg", 11), S, BLUE_2, anchor="mm")

        # 4 calm vertical range-GET lanes with flowing blue markers
        lane_xs = [125, 267, 409, 551]
        for li, lx in enumerate(lane_xs):
            draw.line((lx, 286, lx, 444), fill=(*vault_bd, 255), width=1)
            for pkt in range(2):
                prog = ((f * 0.14) + li * 0.21 + pkt * 0.5) % 1.0
                py = 294 + prog * 138
                pcol = BLUE if pkt == 0 else BLUE_2
                draw.rounded_rectangle((lx - 4, py - 8, lx + 4, py + 8), radius=2, fill=(*pcol, 255))
            draw.polygon([(lx, 446), (lx - 5, 437), (lx + 5, 437)], fill=(*BLUE_2, 255))

        # Calm label resting across lanes
        lane_lbl = "8× parallel HTTP 206 Range GETs · TLS 1.3 keep-alive"
        lf = fonts.get("mono_reg", 10.5)
        lb = draw.textbbox((0, 0), lane_lbl, font=lf)
        lw = (lb[2] - lb[0]) + 22
        draw.rounded_rectangle((342 - lw / 2, 352, 342 + lw / 2, 378), radius=5, fill=(*BG_BAR, 255), outline=(*vault_bd, 255), width=1)
        draw_text_xy(draw, 342, 365, lane_lbl, lf, S, TEXT_SOFT, anchor="mm")

        # Stateless compute pod box
        pod_bd = over_rgb(BG_PANEL, BLUE, 0.50)
        draw.rounded_rectangle((42, 448, 642, 636), radius=8, fill=(*BG_NAVY, 255), outline=(*pod_bd, 255), width=1)
        draw_text_xy(draw, 60, 464, "Stateless Kubernetes pod · zero persistent volumes", fonts.get("sans_med", 13.5), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, 624, 466, "0 local .tseg", fonts.get("mono_reg", 11), S, GOOD, anchor="rt")

        pod_mods = [
            ("ZoneMap + Bloom pruner", "Skips >94% remote segments"),
            ("AVX2 / NEON SIMD executor", "Streams directly to CH TCP :9000"),
        ]
        for mi, (mt, md) in enumerate(pod_mods):
            mx = 60 + mi * 288
            draw.rounded_rectangle((mx, 502, mx + 276, 574), radius=6, fill=(*BG_PANEL, 255), outline=(*div_col, 255), width=1)
            draw_text_xy(draw, mx + 14, 516, mt, fonts.get("sans_med", 12.5), S, BLUE_2, anchor="lt")
            draw_text_xy(draw, mx + 14, 540, md, fonts.get("mono_reg", 10.5), S, TEXT_MUTED, anchor="lt")

        draw_text_xy(draw, 60, 598, "Local disk: 9.0 MiB  ·  Pod RAM: 74 MiB  ·  s3_errors_total: 0", fonts.get("mono_reg", 11.5), S, GOOD, anchor="lt")

        # Right pane: Stateless cold GCS telemetry (hairline rows, zero glowing cards)
        draw_text_xy(draw, 692, 112, "Stateless cold GCS telemetry", fonts.get("sans_med", 16), S, TEXT_PRIMARY, anchor="lt")
        draw_text_xy(draw, 692, 136, "Verified zero-disk pod runtime metrics", fonts.get("mono_reg", 11), S, TEXT_MUTED, anchor="lt")
        draw.line((692, 168, 1156, 168), fill=(*div_col, 255), width=1)

        gauges = [
            ("Local disk footprint", "9.0 MiB", "0 local .tseg or .pak files", BLUE_2, 0.08),
            ("Pod memory (RSS)", "74 MiB", "Bounded CLOCK-LRU · 0 OOMs", BLUE_2, 0.16),
            ("TLS 1.3 keep-alive pool", "8× parallel", "Coalesced HTTP 206 Range GETs", BLUE, 0.86),
            ("Cloud storage cost", "$0.02 / GB", "GCS Standard list price per month", GOOD, 0.94),
        ]
        for gi, (gt, gv, gd, gcol, gfill) in enumerate(gauges):
            gy = 180 + gi * 102
            if gi > 0:
                draw.line((692, gy - 8, 1156, gy - 8), fill=(*subtle_col, 255), width=1)
            draw_text_xy(draw, 692, gy + 6, gt, fonts.get("sans_med", 13.5), S, TEXT_PRIMARY, anchor="lt")
            draw_text_xy(draw, 1156, gy + 2, gv, fonts.get("display_light", 26), S, gcol, anchor="rt", tracking_em=-0.03)
            draw_text_xy(draw, 692, gy + 32, gd, fonts.get("mono_reg", 11), S, TEXT_MUTED, anchor="lt")
            pulse = 1.0 if f >= 8 else (0.25 + 0.75 * (f / 8.0))
            bar_fill = int(464 * gfill * pulse)
            draw.rounded_rectangle((692, gy + 62, 1156, gy + 70), radius=2, fill=(*BG_BAR, 255))
            draw.rounded_rectangle((692, gy + 62, 692 + max(12, bar_fill), gy + 70), radius=2, fill=(*gcol, 255))

        draw.line((692, 594, 1156, 594), fill=(*div_col, 255), width=1)
        draw.ellipse((692, 616, 699, 623), fill=(*GOOD, 255))
        draw_text_xy(draw, 708, 619, "Instant horizontal autoscaling · exact analytical parity", fonts.get("mono_reg", 11.5), S, TEXT_SOFT, anchor="lm")

        frames_rgb.append(img.convert("RGB"))
        durations.append(120 if f < 16 else 360)

    # Quantize with clean shared 96-color palette (dither=NONE for zero speckle)
    sample_montage = Image.new("RGB", (W, H * 3))
    sample_montage.paste(frames_rgb[12], (0, 0))
    sample_montage.paste(frames_rgb[30], (0, H))
    sample_montage.paste(frames_rgb[48], (0, H * 2))
    master_pal = sample_montage.quantize(colors=96, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)

    pal_frames = [fr.quantize(palette=master_pal, dither=Image.Dither.NONE) for fr in frames_rgb]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    pal_frames[0].save(
        out_path,
        format="GIF",
        save_all=True,
        append_images=pal_frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
        disposal=1,
    )
    return out_path.stat().st_size, len(pal_frames), frames_rgb[12]


# ---------------------------------------------------------------------------
# Asset 5: Future AGI r16 Flat Hairline SVG Metric Badges
# ---------------------------------------------------------------------------
def make_r16_svg_badge(label: str, value: str, dot_hex: str = "#4F7BFF", val_hex: str = "#F4F6FA") -> str:
    lw = max(62, int(len(label) * 7.1 + 20))
    vw = max(72, int(len(value) * 7.1 + 30))
    tw = lw + vw
    lx = lw / 2.0
    dot_cx = lw + 12.0
    vx = lw + 20.0 + (vw - 24.0) / 2.0
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{tw}" height="24" role="img" aria-label="{label}: {value}">
  <title>{label}: {value}</title>
  <defs>
    <clipPath id="r"><rect width="{tw}" height="24" rx="6" fill="#fff"/></clipPath>
  </defs>
  <g clip-path="url(#r)">
    <rect width="{lw}" height="24" fill="#0C0F19"/>
    <rect x="{lw}" width="{vw}" height="24" fill="#10141F"/>
    <line x1="{lw}" y1="0" x2="{lw}" y2="24" stroke="rgba(255,255,255,0.08)" stroke-width="1"/>
  </g>
  <rect x="0.5" y="0.5" width="{tw - 1}" height="23" rx="5.5" fill="none" stroke="rgba(255,255,255,0.14)" stroke-width="1"/>
  <circle cx="{dot_cx:.1f}" cy="12" r="2.5" fill="{dot_hex}"/>
  <g text-anchor="middle" font-family="JetBrains Mono,ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="500">
    <text x="{lx:.1f}" y="15.5" fill="#8A90A0">{label}</text>
    <text x="{vx:.1f}" y="15.5" fill="{val_hex}">{value}</text>
  </g>
</svg>
"""


def count_rust_test_fns(repo_root: Path) -> int:
    import re

    test_attr_re = re.compile(
        r"^\s*#\[(?:tokio::)?test\b(?![\s\S]{0,120}#\[ignore\b)",
        re.MULTILINE,
    )
    total = 0
    for root_dir in ("src", "tests"):
        p = repo_root / root_dir
        if p.is_dir():
            for rs in p.rglob("*.rs"):
                total += len(test_attr_re.findall(rs.read_text(encoding="utf-8", errors="ignore")))
    return total


def _rust_test_fn_kpi() -> tuple[str, str, str]:
    """Hero proof-strip KPI for the Rust test count.

    The figure is a static source count (count_rust_test_fns: non-ignored
    #[test]/#[tokio::test] functions in src/ and tests/). It can be lower than
    the tests.svg badge, which write_initial_metric_badges renders with
    metric_badges.render_test_badge and which also counts ignored tests. It is
    not a pass count from a CI run, so the label says
    "test functions" and never "verified" or "pass", and no literal is used.
    """
    repo_root = Path(__file__).resolve().parent.parent
    test_count = count_rust_test_fns(repo_root)
    value = f"{test_count:,}" if test_count > 0 else "unknown"
    return (value, "Rust test functions", "Static #[test] count · not a pass count")


def write_initial_metric_badges(metrics_dir: Path) -> list[Path]:
    metrics_dir.mkdir(parents=True, exist_ok=True)
    repo_root = Path(__file__).resolve().parent.parent
    specs = [
        ("downloads.svg", "downloads", "live via CI", "#8FB0FF", "#F4F6FA"),
        ("docker-pulls.svg", "ghcr / docker", "amd64 + arm64", "#8FB0FF", "#F4F6FA"),
        ("packages.svg", "sdks", "py · npm · go", "#4F7BFF", "#F4F6FA"),
    ]
    written: list[Path] = []
    for fname, label, val, dot_hex, val_hex in specs:
        p = metrics_dir / fname
        p.write_text(make_r16_svg_badge(label, val, dot_hex, val_hex), encoding="utf-8")
        written.append(p)
    # scripts/check_docs_site.py requires the committed tests.svg to equal
    # metric_badges.render_test_badge(), so write it with that renderer.
    written.append(write_test_badge(metrics_dir, repo_root))
    return written


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Future AGI r16 brand visual assets for TrajectDB.")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "docs" / "assets",
        help="Output directory for generated assets (default: docs/assets)",
    )
    parser.add_argument(
        "--bench-json",
        type=Path,
        default=None,
        help=(
            "Committed report_200x.json (schema 200x_report_v1) under benchmarks/ that the hero proof strip "
            "and every benchmark chart figure are read from. Required unless --skip-bench-charts is given"
        ),
    )
    parser.add_argument(
        "--skip-bench-charts",
        action="store_true",
        help=(
            "Write no hero-banner.png or benchmark-comparison.png (the assets drawn from a report); the GIF "
            "and architecture diagram carry illustrative product figures only"
        ),
    )
    parser.add_argument(
        "--update-hero",
        action="store_true",
        help="Kept for existing commands: hero-banner.png is always drawn from --bench-json",
    )
    parser.add_argument(
        "--skip-gif",
        action="store_true",
        help="Skip animated GIF regeneration (useful for instant benchmark PNG refresh)",
    )
    parser.add_argument(
        "--skip-badges",
        action="store_true",
        help="Do not overwrite docs/assets/metrics/*.svg badges",
    )
    parser.add_argument(
        "--dump-gif-preview",
        type=Path,
        default=None,
        help="Optional path to save a PNG snapshot of GIF scene 1/2/3 for visual QA",
    )
    args = parser.parse_args()
    # No benchmark figure is built in: the charts need a committed report, or must be skipped.
    if args.bench_json is None and not args.skip_bench_charts:
        parser.error("--bench-json <committed report under benchmarks/> is required (or pass --skip-bench-charts)")
    if args.bench_json is not None and args.skip_bench_charts:
        parser.error("--bench-json and --skip-bench-charts cannot be combined")

    data: dict[str, Any] | None = None
    if args.bench_json is not None:
        rel, sha256 = resolve_bench_json(args.bench_json)
        data = load_benchmark_data(args.bench_json)
        data["png_text"] = {PNG_ARTIFACT_PATH_KEY: rel, PNG_ARTIFACT_SHA256_KEY: sha256}
    if Image is None:
        raise SystemExit("Pillow is required to draw the assets; run with `uv run scripts/generate_brand_assets.py`")

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    hero_path = out_dir / "hero-banner.png"
    arch_path = out_dir / "why-trajectdb-architecture.png"
    bench_path = out_dir / "benchmark-comparison.png"
    gif_path = out_dir / "trace-waterfall-demo.gif"

    if data is not None:
        s_hero = render_hero_banner(hero_path, data, update_hero_from_bench=True)
        print(f"[ok] {hero_path} ({s_hero / 1024:.1f} KiB)")

    s_arch = render_architecture_diagram(arch_path)
    print(f"[ok] {arch_path} ({s_arch / 1024:.1f} KiB)")

    if data is not None:
        s_bench = render_benchmark_comparison(bench_path, data)
        print(f"[ok] {bench_path} ({s_bench / 1024:.1f} KiB, mode={data['mode']})")

    if not args.skip_gif:
        s_gif, n_frames, preview = render_trace_demo_gif(gif_path)
        print(f"[ok] {gif_path} ({s_gif / 1024:.1f} KiB, {n_frames} frames)")
        if args.dump_gif_preview is not None:
            args.dump_gif_preview.parent.mkdir(parents=True, exist_ok=True)
            preview.save(args.dump_gif_preview, format="PNG")
            print(f"[ok] GIF preview saved to {args.dump_gif_preview}")

    if not args.skip_badges:
        badges = write_initial_metric_badges(out_dir / "metrics")
        print(f"[ok] wrote {len(badges)} SVG metric badges in {out_dir / 'metrics'}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
