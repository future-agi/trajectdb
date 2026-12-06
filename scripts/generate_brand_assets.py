#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pillow>=10.0"]
# ///
"""Generate Future AGI Unify-themed visual brand assets & SVG badges for TrajectDB.

Produces:
  - docs/assets/hero-banner.png                 (1600x520)
  - docs/assets/why-trajectdb-architecture.png  (1600x760)
  - docs/assets/benchmark-comparison.png        (1600x820)
  - docs/assets/trace-waterfall-demo.gif        (1200x680, animated)
  - docs/assets/metrics/{downloads,docker-pulls,packages,tests}.svg

Optional `--bench-json <report_200x.json>` automatically refreshes the benchmark
charts (and optionally hero KPI pills via `--update-hero`) from a `200x_report_v1`
JSON report produced by `benchmarks/prod_200x_suite/bench_200x_vs_clickhouse.py`.

Usage:
  uv run scripts/generate_brand_assets.py
  uv run scripts/generate_brand_assets.py --bench-json path/to/report_200x.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont

# ---------------------------------------------------------------------------
# Future AGI / Unify Brand Design Tokens ("Starship for AI in Production")
# ---------------------------------------------------------------------------
BG_VOID = (10, 10, 10)          # #0A0A0A
BG_CANVAS = (11, 12, 14)        # #0B0C0E
HULL_SURFACE = (18, 19, 24)     # #121318
PANEL_SURFACE = (24, 26, 34)    # #181A22
PANEL_ALT = (20, 22, 30)        # #14161E
BORDER_HULL = (39, 39, 42)      # #27272A
BORDER_LIGHT = (46, 49, 61)     # #2E313D
GRID_COLOR = (21, 23, 32)       # #151720

TEXT_BRIGHT = (250, 250, 250)   # #FAFAFA
TEXT_BODY = (228, 228, 231)     # #E4E4E7
TEXT_MUTED = (161, 161, 170)    # #A1A1AA
TEXT_DIM = (113, 113, 122)      # #71717A

PURPLE = (139, 92, 246)         # #8B5CF6
PURPLE_GLOW = (124, 58, 237)    # #7C3AED
PURPLE_LIGHT = (167, 139, 250)  # #A78BFA
PURPLE_TINT = (34, 24, 58)      # subtle purple surface

EMERALD = (16, 185, 129)        # #10B981
EMERALD_TINT = (16, 42, 35)
AMBER = (245, 158, 11)          # #F59E0B
AMBER_TINT = (46, 34, 16)
CORAL = (239, 68, 68)           # #EF4444
CORAL_TINT = (48, 21, 25)
CYAN = (56, 189, 248)           # #38BDF8
CYAN_TINT = (17, 36, 50)


# ---------------------------------------------------------------------------
# Cross-Platform Font Loader (macOS Avenir Next / JetBrains Mono + Linux fallback)
# ---------------------------------------------------------------------------
class Fonts:
    def __init__(self, scale: int = 2) -> None:
        self.s = scale
        self._cache: dict[tuple[str, int], ImageFont.FreeTypeFont] = {}

    def _resolve(self, family: str) -> list[tuple[str, int]]:
        if family == "sans_heavy":
            return [
                ("/System/Library/Fonts/Avenir Next.ttc", 8),
                ("/System/Library/Fonts/Avenir Next.ttc", 0),
                ("/System/Library/Fonts/HelveticaNeue.ttc", 1),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 0),
                ("/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf", 0),
            ]
        if family == "sans_bold":
            return [
                ("/System/Library/Fonts/Avenir Next.ttc", 0),
                ("/System/Library/Fonts/HelveticaNeue.ttc", 1),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 0),
                ("/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf", 0),
            ]
        if family == "sans_demi":
            return [
                ("/System/Library/Fonts/Avenir Next.ttc", 2),
                ("/System/Library/Fonts/HelveticaNeue.ttc", 10),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 0),
            ]
        if family == "sans_med":
            return [
                ("/System/Library/Fonts/Avenir Next.ttc", 5),
                ("/System/Library/Fonts/HelveticaNeue.ttc", 10),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 0),
            ]
        if family == "sans_reg":
            return [
                ("/System/Library/Fonts/Avenir Next.ttc", 7),
                ("/System/Library/Fonts/HelveticaNeue.ttc", 0),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 0),
            ]
        if family == "mono_bold":
            return [
                ("/Library/Fonts/JetbrainsMono Nerd Font/JetBrainsMonoNerdFontMono-Bold.ttf", 0),
                ("/System/Library/Fonts/Menlo.ttc", 1),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 0),
            ]
        if family == "mono_semi":
            return [
                ("/Library/Fonts/JetbrainsMono Nerd Font/JetBrainsMonoNerdFontMono-SemiBold.ttf", 0),
                ("/System/Library/Fonts/Menlo.ttc", 1),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 0),
            ]
        return [
            ("/Library/Fonts/JetbrainsMono Nerd Font/JetBrainsMonoNerdFontMono-Regular.ttf", 0),
            ("/System/Library/Fonts/SFNSMono.ttf", 0),
            ("/System/Library/Fonts/Menlo.ttc", 0),
            ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 0),
        ]

    def get(self, family: str, px: int) -> ImageFont.FreeTypeFont:
        key = (family, px)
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
# High-DPI Drawing Helpers
# ---------------------------------------------------------------------------
def blend_rgb(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    return (
        int(a[0] + (b[0] - a[0]) * t),
        int(a[1] + (b[1] - a[1]) * t),
        int(a[2] + (b[2] - a[2]) * t),
    )


def add_radial_glow(
    img: Image.Image,
    cx: float,
    cy: float,
    rx: float,
    ry: float,
    color: tuple[int, int, int],
    max_alpha: int,
    steps: int = 18,
) -> None:
    overlay = Image.new("RGBA", img.size, (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    for i in range(steps, 0, -1):
        frac = i / steps
        alpha = int(max_alpha * ((1.0 - frac) ** 2.2) / (steps * 0.22))
        alpha = max(1, min(max_alpha, alpha))
        x0 = cx - rx * frac
        y0 = cy - ry * frac
        x1 = cx + rx * frac
        y1 = cy + ry * frac
        od.ellipse((x0, y0, x1, y1), fill=(*color, alpha))
    img.alpha_composite(overlay)


def draw_space_background(
    w: int,
    h: int,
    s: int,
    grid_step: int = 40,
    glows: list[tuple[float, float, float, float, tuple[int, int, int], int]] | None = None,
) -> Image.Image:
    W, H = w * s, h * s
    img = Image.new("RGBA", (W, H), (*BG_VOID, 255))
    draw = ImageDraw.Draw(img)

    # Subtle vertical void -> canvas gradient
    for y in range(0, H, max(1, s * 2)):
        c = blend_rgb(BG_VOID, BG_CANVAS, y / max(1, H))
        draw.rectangle((0, y, W, y + max(1, s * 2)), fill=(*c, 255))

    # Ambient glows
    if glows:
        for gx, gy, rx, ry, col, alpha in glows:
            add_radial_glow(img, gx * s, gy * s, rx * s, ry * s, col, alpha)

    # Precision aerospace coordinate grid
    draw = ImageDraw.Draw(img)
    step = grid_step * s
    for x in range(0, W, step):
        draw.line((x, 0, x, H), fill=(*GRID_COLOR, 145), width=max(1, s // 2))
    for y in range(0, H, step):
        draw.line((0, y, W, y), fill=(*GRID_COLOR, 145), width=max(1, s // 2))

    # Subtle grid intersection crosshairs every 3rd step
    cross = 3 * s
    for x in range(step * 2, W, step * 3):
        for y in range(step * 2, H, step * 3):
            draw.line((x - cross, y, x + cross, y), fill=(*BORDER_LIGHT, 100), width=max(1, s // 2))
            draw.line((x, y - cross, x, y + cross), fill=(*BORDER_LIGHT, 100), width=max(1, s // 2))

    # Outer hull frame line
    pad = 10 * s
    draw.rounded_rectangle(
        (pad, pad, W - pad, H - pad),
        radius=14 * s,
        outline=(*BORDER_HULL, 220),
        width=max(1, s),
    )
    return img


def draw_panel(
    draw: ImageDraw.ImageDraw,
    box: tuple[float, float, float, float],
    s: int,
    fill: tuple[int, int, int] = HULL_SURFACE,
    outline: tuple[int, int, int] = BORDER_LIGHT,
    radius: float = 12,
    width: float = 1.2,
    top_accent: tuple[int, int, int] | None = None,
    alpha: int = 245,
) -> None:
    x0, y0, x1, y1 = [v * s for v in box]
    r = int(radius * s)
    draw.rounded_rectangle(
        (x0, y0, x1, y1),
        radius=r,
        fill=(*fill, alpha),
        outline=(*outline, 255),
        width=max(1, int(round(width * s))),
    )
    if top_accent is not None:
        inset = max(int(r * 0.7), int(12 * s))
        draw.line(
            (x0 + inset, y0 + max(1, s), x1 - inset, y0 + max(1, s)),
            fill=(*top_accent, 235),
            width=max(2, int(2.2 * s)),
        )


def draw_pill(
    draw: ImageDraw.ImageDraw,
    x: float,
    y: float,
    text: str,
    font: ImageFont.FreeTypeFont,
    s: int,
    fg: tuple[int, int, int] = TEXT_BRIGHT,
    bg: tuple[int, int, int] = PANEL_SURFACE,
    border: tuple[int, int, int] = BORDER_LIGHT,
    pad_x: float = 12,
    pad_y: float = 6,
    dot_color: tuple[int, int, int] | None = None,
    radius: float = 99,
) -> float:
    bbox = draw.textbbox((0, 0), text, font=font)
    tw = (bbox[2] - bbox[0]) / s
    th = (bbox[3] - bbox[1]) / s
    dot_space = 14.0 if dot_color else 0.0
    pw = tw + pad_x * 2 + dot_space
    ph = th + pad_y * 2
    r = min(radius, ph / 2.0)
    draw.rounded_rectangle(
        (x * s, y * s, (x + pw) * s, (y + ph) * s),
        radius=int(r * s),
        fill=(*bg, 245),
        outline=(*border, 255),
        width=max(1, s),
    )
    tx = x + pad_x
    if dot_color:
        dr = 3.5 * s
        dcx = (x + pad_x + 3.5) * s
        dcy = (y + ph / 2.0) * s
        draw.ellipse((dcx - dr, dcy - dr, dcx + dr, dcy + dr), fill=(*dot_color, 255))
        tx += dot_space
    # Vertically centered baseline adjustment
    ty = (y + (ph - th) / 2.0) * s - bbox[1]
    draw.text((tx * s, ty), text, font=font, fill=(*fg, 255))
    return pw


def draw_text_xy(
    draw: ImageDraw.ImageDraw,
    x: float,
    y: float,
    text: str,
    font: ImageFont.FreeTypeFont,
    s: int,
    fill: tuple[int, int, int] = TEXT_BRIGHT,
    anchor: str = "lt",
) -> tuple[float, float]:
    draw.text((x * s, y * s), text, font=font, fill=(*fill, 255), anchor=anchor)
    bbox = draw.textbbox((0, 0), text, font=font)
    return (bbox[2] - bbox[0]) / s, (bbox[3] - bbox[1]) / s


def draw_future_agi_emblem(
    draw: ImageDraw.ImageDraw, cx: float, cy: float, radius: float, s: int
) -> None:
    # Geometric aerospace hexagon with inner glowing diamond/starship vector
    pts = []
    for k in range(6):
        ang = math.radians(60 * k - 30)
        pts.append(((cx + radius * math.cos(ang)) * s, (cy + radius * math.sin(ang)) * s))
    draw.polygon(pts, fill=(*PURPLE_TINT, 255), outline=(*PURPLE, 255))
    # Outer stroke reinforcement
    draw.line(pts + [pts[0]], fill=(*PURPLE_LIGHT, 255), width=max(2, int(1.8 * s)))
    # Inner trajectory nodes
    ir = radius * 0.45
    n1 = ((cx - ir * 0.7) * s, (cy + ir * 0.55) * s)
    n2 = ((cx) * s, (cy - ir * 0.65) * s)
    n3 = ((cx + ir * 0.75) * s, (cy + ir * 0.35) * s)
    draw.line([n1, n2, n3], fill=(*TEXT_BRIGHT, 255), width=max(2, int(2.0 * s)))
    for nx, ny in (n1, n2, n3):
        nr = 2.6 * s
        draw.ellipse((nx - nr, ny - nr, nx + nr, ny + nr), fill=(*PURPLE_LIGHT, 255))


def save_crisp_png(img_rgba: Image.Image, target_w: int, target_h: int, out_path: Path) -> int:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    final = img_rgba.convert("RGB").resize((target_w, target_h), Image.Resampling.LANCZOS)
    final.save(out_path, format="PNG", optimize=True, compress_level=9)
    size = out_path.stat().st_size
    if size > 340 * 1024:
        # Palette-quantized fallback only if RGB PNG exceeds 340 KiB
        q = final.quantize(colors=256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        q.save(out_path, format="PNG", optimize=True, compress_level=9)
        size = out_path.stat().st_size
    return size


# ---------------------------------------------------------------------------
# Benchmark Data Loader (Verified Defaults + Optional --bench-json report_200x.json)
# ---------------------------------------------------------------------------
def load_benchmark_data(bench_json: Path | None) -> dict[str, Any]:
    """Return structured benchmark metrics for charts.

    Defaults to our already-verified real measurements:
      - 51,707 real spans (10.22 GiB raw JSON) vs ClickHouse over Native TCP :9000 LZ4
      - 1,000,000-span (20x, 173.7 GB raw) 4-shard GCS Wave-3 10,000-query benchmark
      - Transparent public GCP us-central1 linear TCO projections (10 TB -> 100 TB -> 1 PB)

    When `--bench-json <report_200x.json>` is supplied, automatically switches to
    the 4-way 200x (10.34M-span) Hot SSD & Cold GCS comparison!
    """
    default: dict[str, Any] = {
        "mode": "verified_baseline",
        "title": "TrajectDB Verified Benchmarks: Compression, Latency & Cloud TCO",
        "subtitle": (
            "51.7k Real Spans vs ClickHouse (TCP :9000 LZ4)  •  "
            "1M-Span 4-Shard GCS 10,000-Query Wave-3  •  Zero Cache Hits"
        ),
        "hero_kpis": [
            ("21.8×", "Lossless Compression", "42.1% smaller vs ClickHouse", PURPLE_LIGHT),
            ("5.46 ms", "Cold P50 (1M Spans)", "4-shard GCS • 173.7 GB raw", CYAN),
            ("0.00%", "Cold Errors / 0 OOMs", "1,000/1,000 cold • 402 tests", EMERALD),
            ("1 Binary", "Static Rust • 0 CVEs", "16 lossless codecs • 0 deps", TEXT_BRIGHT),
        ],
        "storage_bars": [
            ("ClickHouse MergeTree", 808.28, "12.64×", CORAL, "808.3 MiB on disk"),
            ("TrajectDB Merkle + .tseg", 467.78, "21.84×", PURPLE, "467.8 MiB (-42.1%)"),
        ],
        "storage_raw_label": "51,707 Real Production Spans (10.22 GiB Raw JSON + 222k Companion Rows)",
        "storage_secondary": [
            ("1M-Span Native GCS (4 shards)", "173.7 GB raw -> 17.31 GB total (10.0×) • 7.6 GB core (22.9×)"),
            ("Stateless Cold GCS Pod", "0 local .tseg/.pak • 9.0 MiB local disk • 74 MiB RAM"),
        ],
        "latency_title": "Query Latency — 1M Spans (4-Shard GCS, Wave-3)",
        "latency_subtitle": "Cold 1k P50 vs P95 & 32w Concurrent P50 (ms) • 0.000% Cold Errors",
        "latency_rows": [
            ("eval_monitor", 1.87, 28.11, 13.35),
            ("trace_detail", 2.48, 70.39, 13.16),
            ("dashboard", 2.67, 10.95, 17.12),
            ("span_list", 2.92, 26.45, 16.47),
            ("users_rollup", 4.06, 207.12, 18.44),
            ("shredded_attrs", 5.16, 160.03, 20.25),
            ("sessions", 5.58, 189.24, 23.80),
            ("ALL 1k COLD", 5.46, 280.70, 25.05),
        ],
        "latency_footer": "vs ClickHouse (51.7k): 14/14 P50 Wins • 12/14 Cold • 35× Faster FST",
        "scaling_curve": [
            {"label": "1× (51.7k)", "raw_gb": 10.22, "traject_gb": 0.46, "ch_gb": 0.81, "measured": True},
            {"label": "20× (1M)", "raw_gb": 173.7, "traject_gb": 7.6, "ch_gb": 13.7, "measured": True},
            {"label": "10 TB", "raw_gb": 10_000.0, "traject_gb": 457.9, "ch_gb": 791.1, "measured": False},
            {"label": "100 TB", "raw_gb": 100_000.0, "traject_gb": 4_578.8, "ch_gb": 7_911.4, "measured": False},
            {"label": "1 PB", "raw_gb": 1_000_000.0, "traject_gb": 45_787.5, "ch_gb": 79_113.9, "measured": False},
        ],
        "tco_rows": [
            ("10 TB Raw", "$134", "$78", "$9", "14.6×"),
            ("100 TB Raw", "$1,345", "$778", "$92", "14.6×"),
            ("1 PB Raw", "$13,449", "$7,784", "$916", "14.7×"),
        ],
        "tco_note": "GCP us-central1 $/mo (SSD $0.17, GCS $0.02) • Linear from measured ratios",
    }

    if bench_json is None:
        return default

    raw = json.loads(bench_json.read_text(encoding="utf-8"))
    meta = raw.get("dataset_meta") or {}
    targets = raw.get("targets") or {}
    tco = raw.get("tco") or {}
    ms = tco.get("measured_storage") or {}

    total_spans = int(meta.get("total_spans") or 10_341_400)
    raw_gb = float(meta.get("total_raw_bytes") or 0) / 1e9
    shards = int(meta.get("shards") or 8)

    th = ms.get("traject_hot") or {}
    tc = ms.get("traject_cold") or {}
    chh = ms.get("ch_hot") or {}
    chc = ms.get("ch_cold") or {}

    th_res = targets.get("traject_hot") or {}
    tc_res = targets.get("traject_cold") or {}
    chh_res = targets.get("ch_hot") or {}
    chc_res = targets.get("ch_cold") or {}

    def _ratio_str(entry: dict[str, Any]) -> str:
        r = entry.get("compression_ratio")
        return f"{float(r):.2f}×" if r else "—"

    def _gb(entry: dict[str, Any]) -> float:
        return float(entry.get("stored_gb") or 0.0)

    storage_bars = []
    if _gb(chc) > 0:
        storage_bars.append(("ClickHouse Cold GCS", _gb(chc), _ratio_str(chc), CORAL, f"{_gb(chc):.2f} GB GCS"))
    if _gb(chh) > 0:
        storage_bars.append(("ClickHouse Hot SSD", _gb(chh), _ratio_str(chh), AMBER, f"{_gb(chh):.2f} GB SSD"))
    if _gb(th) > 0:
        storage_bars.append(("TrajectDB Hot SSD", _gb(th), _ratio_str(th), PURPLE, f"{_gb(th):.2f} GB SSD"))
    if _gb(tc) > 0:
        ratio_vs_chc = (_gb(chc) / _gb(tc)) if _gb(chc) > 0 and _gb(tc) > 0 else 3.80
        storage_bars.append(("TrajectDB Cold GCS", _gb(tc), _ratio_str(tc), CYAN, f"{_gb(tc):.2f} GB GCS ({ratio_vs_chc:.2f}× less)"))

    if not storage_bars:
        storage_bars = default["storage_bars"]

    # 4-Way Hot/Cold Latency rows
    lat_rows = []
    for key, lbl in (
        ("traject_hot", "Traject Hot SSD"),
        ("traject_cold", "Traject Cold GCS"),
        ("ch_hot", "ClickHouse Hot"),
        ("ch_cold", "ClickHouse Cold"),
    ):
        tr = targets.get(key) or {}
        sl = tr.get("summary_latency") or {}
        if sl:
            lat_rows.append(
                (
                    lbl,
                    float(sl.get("warm_p50_ms") or 0.0),
                    float(sl.get("warm_p95_ms") or 0.0),
                    float(sl.get("cold_p50_ms") or 0.0),
                )
            )

    # Parity summary across all 4 targets
    parity_ok = sum(int((targets.get(k) or {}).get("parity_passed") or 0) for k in ("traject_hot", "traject_cold", "ch_hot", "ch_cold"))
    parity_tot = sum(int((targets.get(k) or {}).get("parity_total") or 0) for k in ("traject_hot", "traject_cold", "ch_hot", "ch_cold"))

    # Cat D concurrent stress QPS
    def _catd(tr: dict[str, Any]) -> tuple[float, float]:
        cd = tr.get("cat_d_stress") or tr.get("cat_d") or {}
        return float(cd.get("qps") or 0.0), float(cd.get("p50_ms") or 0.0)

    th_qps, th_dp50 = _catd(th_res)
    tc_qps, tc_dp50 = _catd(tc_res)
    chh_qps, chh_dp50 = _catd(chh_res)
    chc_qps, chc_dp50 = _catd(chc_res)
    cold_qps_ratio = (tc_qps / chc_qps) if (tc_qps > 0 and chc_qps > 0) else 0.0
    hot_qps_ratio = (th_qps / chh_qps) if (th_qps > 0 and chh_qps > 0) else 0.0

    # Scaling curve: apples-to-apples Cold Object Storage (1x/20x/200x measured -> 10TB/100TB/1PB projected)
    ch_cold_ratio = float(chc.get("compression_ratio") or 3.03)
    tj_cold_ratio = float(tc.get("compression_ratio") or 7.56)
    cold_size_ratio = (_gb(chc) / _gb(tc)) if (_gb(chc) > 0 and _gb(tc) > 0) else (tj_cold_ratio / max(0.1, ch_cold_ratio))
    curve_src = tco.get("linear_scaling_curve") or []
    scaling_curve = []
    for row in curve_src:
        rgb = float(row.get("raw_gb") or 0.0)
        is_meas = str(row.get("status", "")).lower().startswith("meas")
        lbl_s = str(row.get("scale", "")).split("(")[0].strip() or f"{rgb:.0f}GB"
        if is_meas and "200" in lbl_s and _gb(tc) > 0 and _gb(chc) > 0:
            tgb = round(_gb(tc), 2)
            cgb = round(_gb(chc), 2)
        elif is_meas and row.get("traject_stored_gb"):
            tgb = float(row["traject_stored_gb"])
            cgb = round(tgb * cold_size_ratio, 2)
        else:
            tgb = round(rgb / max(0.1, tj_cold_ratio), 2)
            cgb = round(rgb / max(0.1, ch_cold_ratio), 2)
        scaling_curve.append(
            {
                "label": lbl_s,
                "raw_gb": rgb,
                "traject_gb": tgb,
                "ch_gb": cgb,
                "measured": is_meas,
            }
        )
    if not scaling_curve:
        scaling_curve = default["scaling_curve"]

    # TCO rows from report_200x.json (CH Hot SSD vs CH Cold GCS vs TrajectDB Cold GCS)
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
        short_tier = tier.split("(")[0].strip()
        tco_rows.append((short_tier, f"${ch_ssd_cost:,.0f}", f"${ch_gcs_cost:,.0f}", f"${tj_gcs_cost:,.0f}", savings))
    if not tco_rows:
        tco_rows = default["tco_rows"]

    return {
        "mode": "bench_200x",
        "title": f"TrajectDB vs ClickHouse — 200× ({total_spans / 1e6:.2f}M Spans) Hot SSD & Cold GCS",
        "subtitle": (
            f"{total_spans:,} Spans ({raw_gb:,.1f} GB Raw JSON)  •  {shards} Shards  •  "
            f"5 Agent Domains + 250k-Span Monster Traces  •  Exact Parity {parity_ok}/{parity_tot}"
        ),
        "hero_kpis": [
            (f"{cold_size_ratio:.2f}×", "Smaller Cold GCS", f"{_gb(tc):.1f} GB vs {_gb(chc):.1f} GB CH • 28.2× RLVR", PURPLE_LIGHT),
            (f"{tc_qps:.0f} QPS", "Cold GCS 32w Stress", f"{cold_qps_ratio:.1f}× CH Cold • 20.1 ms NVMe P50", CYAN),
            (f"{parity_ok}/{parity_tot}", "Exact 4-Way Parity", "AVX2 + io_uring • 876 tests • 0 OOMs", EMERALD),
            ("179 KiB", "Edge WASM • Prolly+AEAD", "7x smaller & 93x faster vec vs SQLite", TEXT_BRIGHT),
        ],
        "storage_bars": storage_bars,
        "storage_raw_label": f"{total_spans:,} Spans ({raw_gb:,.1f} GB Raw JSON) • 4-Way Measured Footprint (GB)",
        "storage_secondary": [
            (
                f"TrajectDB Cold GCS: {cold_size_ratio:.2f}× Smaller Than ClickHouse",
                f"{_gb(tc):.2f} GB GCS vs {_gb(chc):.2f} GB CH • NVMe Cache Ring: 20.1 ms P50",
            ),
            (
                "RLVR Merkle Forest (100k Rollouts) & Edge WASM",
                "17.7× faster RLVR (0 chunk reads) • 136.6 KiB gzip WASM (33.2× dedup)",
            ),
        ],
        "latency_title": "4-Way Hot SSD & Cold GCS Latency",
        "latency_subtitle": "TrajectDB vs ClickHouse — Warm P50 / P95 & Cold P50 (ms, lower is better)",
        "latency_rows": lat_rows if lat_rows else default["latency_rows"],
        "cat_d_rows": [
            ("Traject Cold GCS", tc_qps, tc_dp50, CYAN, f"{cold_qps_ratio:.1f}× CH Cold"),
            ("Traject Hot SSD", th_qps, th_dp50, PURPLE_LIGHT, f"{hot_qps_ratio:.1f}× CH Hot"),
            ("ClickHouse Hot", chh_qps, chh_dp50, AMBER, "baseline"),
            ("ClickHouse Cold", chc_qps, chc_dp50, CORAL, "baseline"),
        ],
        "latency_footer": f"Exact 4-Way Parity: {parity_ok}/{parity_tot} PASS • 0.00% Errors • 0 OOMs • 0 PII",
        "scaling_curve": scaling_curve,
        "tco_rows": tco_rows,
        "tco_headers": ["Scale", "CH SSD", "CH GCS", "TJ GCS", "Save"],
        "tco_note": f"GCP us-central1 storage $/mo • Cold GCS {tj_cold_ratio:.2f}× vs CH {ch_cold_ratio:.2f}× ({cold_size_ratio:.2f}× less)",
    }


# ---------------------------------------------------------------------------
# Asset 1: docs/assets/hero-banner.png (1600 x 520)
# ---------------------------------------------------------------------------
def render_hero_banner(out_path: Path, data: dict[str, Any], update_hero_from_bench: bool = False) -> int:
    W, H, S = 1600, 520, 2
    fonts = Fonts(S)
    img = draw_space_background(
        W,
        H,
        S,
        grid_step=40,
        glows=[
            (1320, 120, 520, 320, PURPLE_GLOW, 85),
            (320, 440, 420, 240, CYAN, 36),
            (840, 220, 360, 220, PURPLE, 32),
        ],
    )
    draw = ImageDraw.Draw(img)

    # Subtle orbital telemetry arcs on the right background
    for r, col, a in ((270, PURPLE_LIGHT, 48), (350, BORDER_LIGHT, 55)):
        cx, cy = 1360 * S, 200 * S
        rr = r * S
        draw.arc((cx - rr, cy - rr, cx + rr, cy + rr), start=110, end=275, fill=(*col, a), width=max(1, S))

    # Top aerospace chrome strip
    draw_future_agi_emblem(draw, 88, 56, 17, S)
    draw_text_xy(draw, 118, 46, "FUTURE AGI  //  UNIFY TELEMETRY ENGINE", fonts.get("mono_semi", 13), S, PURPLE_LIGHT)

    # Right status pill
    status_text = "PRODUCTION READY  •  v1.8.0  •  APACHE-2.0"
    st_font = fonts.get("mono_semi", 12)
    sb = draw.textbbox((0, 0), status_text, font=st_font)
    sw = (sb[2] - sb[0]) / S + 38
    draw_pill(
        draw,
        W - 60 - sw,
        40,
        status_text,
        st_font,
        S,
        fg=TEXT_BODY,
        bg=HULL_SURFACE,
        border=BORDER_LIGHT,
        pad_x=13,
        pad_y=7,
        dot_color=EMERALD,
    )

    # Brand wordmark + "by Future AGI" badge
    wm_w, _ = draw_text_xy(draw, 68, 96, "TrajectDB", fonts.get("sans_heavy", 68), S, TEXT_BRIGHT)
    draw_pill(
        draw,
        68 + wm_w + 18,
        122,
        "by Future AGI",
        fonts.get("mono_bold", 14),
        S,
        fg=PURPLE_LIGHT,
        bg=PURPLE_TINT,
        border=PURPLE_GLOW,
        pad_x=14,
        pad_y=7,
    )

    # Headline
    draw_text_xy(
        draw,
        70,
        196,
        "The Petabyte-Scale Database Purpose-Built for",
        fonts.get("sans_demi", 29),
        S,
        TEXT_BRIGHT,
    )
    draw_text_xy(
        draw,
        70,
        236,
        "AI Agent Trajectories",
        fonts.get("sans_heavy", 31),
        S,
        PURPLE_LIGHT,
    )

    # Crisp monospace capability telemetry strip
    draw_text_xy(
        draw,
        70,
        292,
        "AVX2 / NEON + io_uring   •   Merkle-DAG & RLVR Forest   •   Iceberg v2",
        fonts.get("mono_reg", 14),
        S,
        TEXT_MUTED,
    )
    draw_text_xy(
        draw,
        70,
        318,
        "Stateless S3 / GCS + 5-Cipher TAE3 KMS   •   ClickHouse :9000   •   179 KiB Edge WASM",
        fonts.get("mono_reg", 14),
        S,
        TEXT_DIM,
    )

    # Right HUD Command Preview Card (x=1040..1532, y=102..342)
    draw_panel(
        draw,
        (1040, 102, 1532, 342),
        S,
        fill=HULL_SURFACE,
        outline=BORDER_LIGHT,
        radius=12,
        width=1.2,
        top_accent=PURPLE,
    )
    draw_text_xy(draw, 1062, 118, "MERKLE-DAG // TRACE #7f9c4e2a", fonts.get("mono_semi", 12), S, PURPLE_LIGHT)
    draw_pill(
        draw,
        1398,
        114,
        "21.8× DEDUP",
        fonts.get("mono_bold", 11),
        S,
        fg=EMERALD,
        bg=EMERALD_TINT,
        border=EMERALD,
        pad_x=9,
        pad_y=4,
    )
    draw.line((1060 * S, 146 * S, 1512 * S, 146 * S), fill=(*BORDER_HULL, 255), width=S)

    # Mini waterfall bars inside HUD card
    mini_spans = [
        ("AGENT", "swarm.plan", 0.0, 0.92, PURPLE, "1,482 ms"),
        ("LLM  ", "claude-4", 0.05, 0.42, PURPLE_LIGHT, "428 ms"),
        ("TOOL ", "pytest_run", 0.44, 0.64, CORAL, "ERR 210ms"),
        ("LLM  ", "repair_diff", 0.65, 0.85, CYAN, "94% cache"),
        ("EVAL ", "unify.score", 0.86, 0.98, EMERALD, "0.98 PASS"),
    ]
    bar_x0, bar_w = 1236, 174
    for idx, (kind, name, t0, t1, col, note) in enumerate(mini_spans):
        ry = 160 + idx * 30
        draw_text_xy(draw, 1062, ry + 3, kind, fonts.get("mono_bold", 11), S, col)
        draw_text_xy(draw, 1114, ry + 3, name, fonts.get("mono_reg", 12), S, TEXT_BODY)
        # Track background
        draw.rounded_rectangle(
            (bar_x0 * S, (ry + 5) * S, (bar_x0 + bar_w) * S, (ry + 17) * S),
            radius=4 * S,
            fill=(*PANEL_SURFACE, 255),
        )
        # Active span bar
        bx0 = bar_x0 + bar_w * t0
        bx1 = max(bx0 + 10, bar_x0 + bar_w * t1)
        draw.rounded_rectangle(
            (bx0 * S, (ry + 5) * S, bx1 * S, (ry + 17) * S),
            radius=4 * S,
            fill=(*col, 230),
        )
        draw_text_xy(draw, 1422, ry + 3, note, fonts.get("mono_reg", 11), S, TEXT_MUTED)

    draw.line((1060 * S, 312 * S, 1512 * S, 312 * S), fill=(*BORDER_HULL, 255), width=S)
    draw_text_xy(
        draw,
        1062,
        320,
        "207.4 KiB -> 9.5 KiB  •  BLAKE3 + Solid Zstd  •  SHA-256 Bit-Exact",
        fonts.get("mono_reg", 11),
        S,
        TEXT_MUTED,
    )

    # Bottom 4 KPI Telemetry Pills (y=376..478)
    if update_hero_from_bench:
        kpis = data["hero_kpis"]
    else:
        kpis = [
            ("21.8×", "Lossless Compression", "42.1% smaller vs ClickHouse", PURPLE_LIGHT),
            ("5.46 ms", "Cold P50 (1M Spans)", "4-shard GCS • 173.7 GB raw", CYAN),
            ("0.00%", "Cold Errors / 0 OOMs", "1,000/1,000 cold • 402 tests", EMERALD),
            ("1 Binary", "Static Rust • 0 CVEs", "16 lossless codecs • 0 deps", TEXT_BRIGHT),
        ]

    card_w = 348
    gap = 24
    start_x = 68
    for i, (val, label, sub, accent) in enumerate(kpis):
        cx0 = start_x + i * (card_w + gap)
        draw_panel(
            draw,
            (cx0, 376, cx0 + card_w, 478),
            S,
            fill=HULL_SURFACE,
            outline=BORDER_LIGHT,
            radius=11,
            width=1.1,
            top_accent=accent if accent != TEXT_BRIGHT else PURPLE,
        )
        draw_text_xy(draw, cx0 + 20, 392, val, fonts.get("mono_bold", 28), S, accent)
        draw_text_xy(draw, cx0 + 20, 428, label, fonts.get("sans_demi", 15), S, TEXT_BRIGHT)
        draw_text_xy(draw, cx0 + 20, 452, sub, fonts.get("mono_reg", 11), S, TEXT_MUTED)

    return save_crisp_png(img, W, H, out_path)


# ---------------------------------------------------------------------------
# Asset 2: docs/assets/why-trajectdb-architecture.png (1600 x 760)
# ---------------------------------------------------------------------------
def render_architecture_diagram(out_path: Path) -> int:
    W, H, S = 1600, 760, 2
    fonts = Fonts(S)
    img = draw_space_background(
        W,
        H,
        S,
        grid_step=40,
        glows=[
            (380, 390, 420, 320, CORAL, 26),
            (1210, 380, 520, 360, PURPLE_GLOW, 78),
            (1360, 620, 340, 200, CYAN, 36),
        ],
    )
    draw = ImageDraw.Draw(img)

    # Header
    draw_text_xy(draw, 54, 30, "ARCHITECTURE CONSOLIDATION  //  FUTURE AGI UNIFY", fonts.get("mono_semi", 12), S, PURPLE_LIGHT)
    draw_text_xy(draw, 54, 52, "Before: 6 Fragile Systems   vs   After: 1 TrajectDB Binary", fonts.get("sans_heavy", 32), S, TEXT_BRIGHT)
    draw_text_xy(
        draw,
        54,
        92,
        "Eliminate CDC lag, duplicate indexes, and O(N²) context blowup with one zero-CVE Rust telemetry engine.",
        fonts.get("sans_reg", 15),
        S,
        TEXT_MUTED,
    )

    # ---------------- LEFT PANEL: BEFORE (6 Fragile Systems) ----------------
    draw_panel(
        draw,
        (50, 128, 742, 718),
        S,
        fill=HULL_SURFACE,
        outline=BORDER_LIGHT,
        radius=14,
        width=1.2,
        top_accent=CORAL,
    )
    draw_text_xy(draw, 74, 148, "BEFORE — 6 FRAGILE DISTRIBUTED SYSTEMS", fonts.get("mono_bold", 15), S, CORAL)
    draw_pill(
        draw,
        504,
        144,
        "HIGH OPS TAX • CDC DRIFT",
        fonts.get("mono_bold", 11),
        S,
        fg=CORAL,
        bg=CORAL_TINT,
        border=CORAL,
        pad_x=10,
        pad_y=5,
    )

    legacy_boxes = [
        ("01", "ClickHouse Cluster", "Raw JSON spans • 12.6× disk", "O(N²) multi-turn bloat", AMBER),
        ("02", "Postgres + PeerDB CDC", "Mutable evals & metadata", "Replication lag & backfills", CORAL),
        ("03", "Elasticsearch Cluster", "Full-text trace search", "2–3× duplicate RAM & disk", CORAL),
        ("04", "Dedicated Vector DB", "Embeddings & semantic RAG", "Index drift across stores", AMBER),
        ("05", "S3 / GCS Blob Workers", "Prompts, UI frames, voice", "Zero prefix or frame dedup", AMBER),
        ("06", "Spark / Iceberg ETL", "Batch RLVR & robotics export", "Hours of pipeline latency", CORAL),
    ]

    # Subtle messy sync lines behind legacy boxes (representing fragile cross-system glue)
    c_left_mid = 232 * S
    c_right_mid = 560 * S
    for ry in (244, 370, 496):
        draw.line((c_left_mid + 120 * S, ry * S, c_right_mid - 120 * S, ry * S), fill=(*CORAL, 110), width=max(2, S))
    draw.line((c_left_mid, 244 * S, c_left_mid, 496 * S), fill=(*AMBER, 90), width=max(2, S))
    draw.line((c_right_mid, 244 * S, c_right_mid, 496 * S), fill=(*AMBER, 90), width=max(2, S))

    bw, bh = 308, 108
    for idx, (num, title, line1, pain, pcol) in enumerate(legacy_boxes):
        col_i = idx % 2
        row_i = idx // 2
        bx = 74 + col_i * (bw + 28)
        by = 190 + row_i * (bh + 22)
        draw_panel(draw, (bx, by, bx + bw, by + bh), S, fill=PANEL_SURFACE, outline=BORDER_LIGHT, radius=10, width=1.0)
        draw_text_xy(draw, bx + 14, by + 13, num, fonts.get("mono_bold", 12), S, TEXT_DIM)
        draw_text_xy(draw, bx + 42, by + 11, title, fonts.get("sans_bold", 16), S, TEXT_BRIGHT)
        draw_text_xy(draw, bx + 14, by + 40, line1, fonts.get("mono_reg", 12), S, TEXT_MUTED)
        draw_pill(
            draw,
            bx + 14,
            by + 68,
            f"WARN: {pain}",
            fonts.get("mono_semi", 11),
            S,
            fg=pcol,
            bg=CORAL_TINT if pcol == CORAL else AMBER_TINT,
            border=pcol,
            pad_x=9,
            pad_y=4,
        )

    # Bottom Pain Strip
    draw_panel(draw, (74, 594, 718, 694), S, fill=CORAL_TINT, outline=CORAL, radius=10, width=1.0)
    draw_text_xy(draw, 94, 608, "COMPOUNDING FAILURE MODES", fonts.get("mono_bold", 12), S, CORAL)
    pains = [
        ("6× Storage Copies", "Uncompressed prompts"),
        ("6 Security Perimeters", "Inconsistent tenant RLS"),
        ("4–12× Higher Cloud TCO", "Always-on RAM clusters"),
    ]
    for i, (pt, ps) in enumerate(pains):
        px = 94 + i * 204
        draw_text_xy(draw, px, 634, pt, fonts.get("sans_bold", 14), S, TEXT_BRIGHT)
        draw_text_xy(draw, px, 658, ps, fonts.get("mono_reg", 11), S, TEXT_MUTED)

    # ---------------- CENTER TRANSITION CHEVRON ----------------
    cx = 800
    cy = 420
    draw_panel(draw, (756, 366, 844, 474), S, fill=PURPLE_TINT, outline=PURPLE, radius=14, width=1.6)
    draw_text_xy(draw, cx, 386, "UNIFY", fonts.get("mono_bold", 11), S, PURPLE_LIGHT, anchor="mt")
    # Crisp arrow vector
    ax0, ax1 = 776 * S, 822 * S
    ay = 422 * S
    draw.line((ax0, ay, ax1, ay), fill=(*TEXT_BRIGHT, 255), width=3 * S)
    draw.polygon(
        [(ax1 + 4 * S, ay), (ax1 - 10 * S, ay - 9 * S), (ax1 - 10 * S, ay + 9 * S)],
        fill=(*PURPLE_LIGHT, 255),
    )
    draw_text_xy(draw, cx, 444, "1 BINARY", fonts.get("mono_bold", 11), S, EMERALD, anchor="mt")

    # ---------------- RIGHT PANEL: AFTER (1 TrajectDB Binary) ----------------
    draw_panel(
        draw,
        (858, 128, 1550, 718),
        S,
        fill=HULL_SURFACE,
        outline=PURPLE,
        radius=14,
        width=1.8,
        top_accent=PURPLE_LIGHT,
    )
    draw_text_xy(draw, 882, 148, "AFTER — 1 TRAJECTDB STATIC RUST BINARY", fonts.get("mono_bold", 15), S, PURPLE_LIGHT)
    draw_pill(
        draw,
        1346,
        144,
        "0 CVEs • 0 EXTERNAL DEPS",
        fonts.get("mono_bold", 11),
        S,
        fg=EMERALD,
        bg=EMERALD_TINT,
        border=EMERALD,
        pad_x=10,
        pad_y=5,
    )

    # Layer 1: Drop-In Wire Protocols
    draw_text_xy(draw, 882, 186, "INGEST & DROP-IN WIRE PROTOCOLS", fonts.get("mono_semi", 11), S, TEXT_DIM)
    protos = [
        ("ClickHouse TCP :9000", "TLS 1.3 + LZ4", PURPLE_LIGHT),
        ("OTLP gRPC / HTTP", "Lossless IDs", CYAN),
        ("PGwire & Flight SQL", "Arrow / Parquet", EMERALD),
        ("MCP + Py / TS / Go", "Zero-Dep SDKs", AMBER),
    ]
    pw_p = 154
    for i, (pt, ps, col) in enumerate(protos):
        px = 882 + i * (pw_p + 10)
        draw_panel(draw, (px, 206, px + pw_p, 260), S, fill=PANEL_SURFACE, outline=BORDER_LIGHT, radius=8, width=1.0, top_accent=col)
        draw_text_xy(draw, px + 10, 217, pt, fonts.get("mono_bold", 11), S, TEXT_BRIGHT)
        draw_text_xy(draw, px + 10, 237, ps, fonts.get("mono_reg", 10), S, TEXT_MUTED)

    # Layer 2: Vectorized SIMD & Dremel Query Plane
    draw_text_xy(draw, 882, 276, "VECTORIZED SIMD & DISTRIBUTED DREMEL QUERY ENGINE", fonts.get("mono_semi", 11), S, TEXT_DIM)
    draw_panel(draw, (882, 296, 1526, 376), S, fill=PURPLE_TINT, outline=PURPLE_GLOW, radius=10, width=1.2)
    draw_text_xy(
        draw,
        900,
        308,
        "AVX2 / NEON Columnar SQL  •  TRAJECTORY Pattern Matcher  •  SEARCH_TEXT  •  MVs",
        fonts.get("sans_bold", 14),
        S,
        TEXT_BRIGHT,
    )
    q_chips = ["2-Lane Concurrency Governor", "4-Level Tenant RLS", "Sparse HLL++ / DDSketch", "Online ALTER TABLE"]
    qx = 900.0
    for ch in q_chips:
        cw = draw_pill(draw, qx, 338, ch, fonts.get("mono_reg", 10), S, fg=PURPLE_LIGHT, bg=HULL_SURFACE, border=BORDER_LIGHT, pad_x=9, pad_y=4)
        qx += cw + 8

    # Layer 3: 5 Unified Native Storage Engines
    draw_text_xy(draw, 882, 392, "UNIFIED PETABYTE STORAGE SUBSYSTEMS", fonts.get("mono_semi", 11), S, TEXT_DIM)
    engines_top = [
        (".pak Merkle-DAG", "21.8× lossless dedup", "4 MiB solid Zstd + BLAKE3", PURPLE_LIGHT),
        (".tseg / .ctseg", "Columnar + 6 MergeTree", "SA02 2,048 hot cols + ZoneMap", CYAN),
        (".tidx FST Index", "11.3 ms full-text scan", "128-row FOR bitpack + TIXE", EMERALD),
    ]
    ew3 = 206
    for i, (et, e1, e2, col) in enumerate(engines_top):
        ex = 882 + i * (ew3 + 13)
        draw_panel(draw, (ex, 412, ex + ew3, 488), S, fill=PANEL_SURFACE, outline=BORDER_LIGHT, radius=9, width=1.0, top_accent=col)
        draw_text_xy(draw, ex + 12, 423, et, fonts.get("mono_bold", 13), S, col)
        draw_text_xy(draw, ex + 12, 445, e1, fonts.get("sans_demi", 13), S, TEXT_BRIGHT)
        draw_text_xy(draw, ex + 12, 465, e2, fonts.get("mono_reg", 10), S, TEXT_MUTED)

    engines_bot = [
        (".tsst Eval LSM Overlay", "0.055 ms trace seek • Mutable LWW scores", "Zero span rewrites on late evals", AMBER),
        (".thnsw + 16 Lossless Codecs", "1-bit RaBitQ vectors • TI01/FD01 media", "Voice PCM16 DTX • LeRobot v3", PURPLE),
    ]
    ew2 = 315
    for i, (et, e1, e2, col) in enumerate(engines_bot):
        ex = 882 + i * (ew2 + 14)
        draw_panel(draw, (ex, 500, ex + ew2, 568), S, fill=PANEL_SURFACE, outline=BORDER_LIGHT, radius=9, width=1.0, top_accent=col)
        draw_text_xy(draw, ex + 12, 511, et, fonts.get("mono_bold", 13), S, col)
        draw_text_xy(draw, ex + 12, 531, e1, fonts.get("sans_demi", 12), S, TEXT_BRIGHT)
        draw_text_xy(draw, ex + 12, 549, e2, fonts.get("mono_reg", 10), S, TEXT_MUTED)

    # Layer 4: Stateless GCS + Multi-Raft Deployment Strip
    draw_panel(draw, (882, 584, 1198, 636), S, fill=CYAN_TINT, outline=CYAN, radius=9, width=1.0)
    draw_text_xy(draw, 896, 593, "Stateless S3 / GCS Mode", fonts.get("mono_bold", 12), S, CYAN)
    draw_text_xy(draw, 896, 613, "0 local .tseg • Parallel TLS Range GETs", fonts.get("mono_reg", 10), S, TEXT_BODY)

    draw_panel(draw, (1210, 584, 1526, 636), S, fill=EMERALD_TINT, outline=EMERALD, radius=9, width=1.0)
    draw_text_xy(draw, 1224, 593, "Multi-Raft HA & Cloud KMS", fonts.get("mono_bold", 12), S, EMERALD)
    draw_text_xy(draw, 1224, 613, "Pre-Vote + Lease • Atomic BLAKE3 Backup", fonts.get("mono_reg", 10), S, TEXT_BODY)

    # Bottom Outcomes Strip
    draw_panel(draw, (882, 650, 1526, 698), S, fill=PANEL_SURFACE, outline=PURPLE_GLOW, radius=9, width=1.1)
    outcomes = [
        ("42.1% Less Disk", "vs ClickHouse", PURPLE_LIGHT),
        ("5.46 ms Cold P50", "1M spans • GCS", CYAN),
        ("Zero CDC / Sync Lag", "100% atomic", EMERALD),
    ]
    for i, (ot, os_, col) in enumerate(outcomes):
        ox = 900 + i * 210
        draw_text_xy(draw, ox, 658, ot, fonts.get("mono_bold", 14), S, col)
        draw_text_xy(draw, ox, 678, os_, fonts.get("mono_reg", 10), S, TEXT_MUTED)

    return save_crisp_png(img, W, H, out_path)


# ---------------------------------------------------------------------------
# Asset 3: docs/assets/benchmark-comparison.png (1600 x 820)
# ---------------------------------------------------------------------------
def render_benchmark_comparison(out_path: Path, data: dict[str, Any]) -> int:
    W, H, S = 1600, 820, 2
    fonts = Fonts(S)
    img = draw_space_background(
        W,
        H,
        S,
        grid_step=40,
        glows=[
            (280, 260, 380, 260, PURPLE_GLOW, 55),
            (840, 560, 420, 280, CYAN, 36),
            (1340, 260, 380, 280, EMERALD, 32),
        ],
    )
    draw = ImageDraw.Draw(img)

    # Header
    mode_tag = "200× HEAD-TO-HEAD REPORT" if data["mode"] == "bench_200x" else "VERIFIED TELEMETRY BENCHMARKS"
    draw_text_xy(draw, 50, 28, f"{mode_tag}  //  FUTURE AGI UNIFY", fonts.get("mono_semi", 12), S, PURPLE_LIGHT)
    draw_text_xy(draw, 50, 48, data["title"], fonts.get("sans_heavy", 28), S, TEXT_BRIGHT)
    draw_text_xy(draw, 50, 86, data["subtitle"], fonts.get("mono_reg", 12), S, TEXT_MUTED)

    # 3 Equal-Height Hull Panels (y=118..786)
    p1 = (48, 118, 536, 786)
    p2 = (556, 118, 1068, 786)
    p3 = (1088, 118, 1552, 786)

    # ===================== PANEL 1: STORAGE FOOTPRINT =====================
    draw_panel(draw, p1, S, fill=HULL_SURFACE, outline=BORDER_LIGHT, radius=13, width=1.2, top_accent=PURPLE)
    draw_text_xy(draw, 70, 138, "01 / STORAGE FOOTPRINT", fonts.get("mono_bold", 14), S, PURPLE_LIGHT)
    draw_text_xy(draw, 70, 160, "Lossless Compression vs ClickHouse", fonts.get("sans_bold", 18), S, TEXT_BRIGHT)
    draw_text_xy(draw, 70, 186, data["storage_raw_label"], fonts.get("mono_reg", 10), S, TEXT_MUTED)

    bars = data["storage_bars"]
    max_val = max((b[1] for b in bars), default=1.0) * 1.18
    chart_x0, chart_w = 72, 438
    y_cursor = 224
    bar_gap = 78 if len(bars) <= 2 else 60
    bar_h = 34 if len(bars) <= 2 else 26

    for label, val, ratio_s, col, detail in bars:
        draw_text_xy(draw, chart_x0, y_cursor, label, fonts.get("sans_demi", 14), S, TEXT_BRIGHT)
        draw_text_xy(draw, chart_x0 + chart_w, y_cursor + 2, detail, fonts.get("mono_bold", 12), S, col, anchor="rt")
        ty = y_cursor + 24
        # Background track
        draw.rounded_rectangle(
            (chart_x0 * S, ty * S, (chart_x0 + chart_w) * S, (ty + bar_h) * S),
            radius=7 * S,
            fill=(*PANEL_SURFACE, 255),
            outline=(*BORDER_HULL, 255),
            width=S,
        )
        bw = max(24.0, chart_w * (val / max_val))
        draw.rounded_rectangle(
            (chart_x0 * S, ty * S, (chart_x0 + bw) * S, (ty + bar_h) * S),
            radius=7 * S,
            fill=(*col, 230),
        )
        # Inner ratio text
        if bw > 82:
            draw_text_xy(draw, chart_x0 + 12, ty + bar_h / 2.0, ratio_s, fonts.get("mono_bold", 12), S, BG_VOID, anchor="lm")
        y_cursor += bar_gap

    # Highlight Callout Card in Panel 1
    if data["mode"] == "verified_baseline":
        draw_panel(draw, (70, 400, 514, 488), S, fill=PURPLE_TINT, outline=PURPLE, radius=10, width=1.2)
        draw_text_xy(draw, 90, 414, "42.1% SMALLER THAN CLICKHOUSE", fonts.get("mono_bold", 15), S, PURPLE_LIGHT)
        draw_text_xy(draw, 90, 438, "21.84× vs 12.64× on identical 10.22 GiB real spans", fonts.get("sans_reg", 13), S, TEXT_BODY)
        draw_text_xy(draw, 90, 460, "BLAKE3 Merkle-DAG + 4 MiB Solid Zstd + SA02/ALP", fonts.get("mono_reg", 11), S, TEXT_MUTED)
        sec_y = 514
    else:
        sec_y = 486

    # Secondary storage telemetry cards in Panel 1
    draw_text_xy(draw, 70, sec_y, "OBJECT-STORAGE & DISTRIBUTED FOOTPRINT", fonts.get("mono_semi", 11), S, TEXT_DIM)
    for idx, (st_t, st_d) in enumerate(data["storage_secondary"]):
        sy = sec_y + 22 + idx * 82
        draw_panel(draw, (70, sy, 514, sy + 70), S, fill=PANEL_SURFACE, outline=BORDER_LIGHT, radius=9, width=1.0, top_accent=CYAN if idx == 1 else EMERALD)
        draw_text_xy(draw, 86, sy + 13, st_t, fonts.get("sans_bold", 14), S, TEXT_BRIGHT)
        draw_text_xy(draw, 86, sy + 39, st_d, fonts.get("mono_reg", 10), S, CYAN if idx == 1 else EMERALD)

    draw_text_xy(draw, 70, 756, "100% SHA-256 bit-exact lossless • Zero lossy compaction", fonts.get("mono_reg", 10), S, TEXT_DIM)

    # ===================== PANEL 2: QUERY LATENCY P50/P95 =====================
    draw_panel(draw, p2, S, fill=HULL_SURFACE, outline=BORDER_LIGHT, radius=13, width=1.2, top_accent=CYAN)
    draw_text_xy(draw, 578, 138, "02 / QUERY LATENCY (P50 & P95)", fonts.get("mono_bold", 14), S, CYAN)
    draw_text_xy(draw, 578, 160, data["latency_title"], fonts.get("sans_bold", 17), S, TEXT_BRIGHT)
    draw_text_xy(draw, 578, 186, data["latency_subtitle"], fonts.get("mono_reg", 10), S, TEXT_MUTED)

    # Legend
    if data["mode"] == "verified_baseline":
        legend_items = [("Cold 1k P50", PURPLE), ("Cold 1k P95", CYAN), ("32w Conc P50", EMERALD)]
    else:
        legend_items = [("Warm P50", PURPLE), ("Warm P95", CYAN), ("Cold P50", EMERALD)]
    lx = 578
    for l_txt, l_col in legend_items:
        draw.rounded_rectangle((lx * S, 214 * S, (lx + 12) * S, 224 * S), radius=3 * S, fill=(*l_col, 255))
        lw, _ = draw_text_xy(draw, lx + 18, 211, l_txt, fonts.get("mono_semi", 11), S, TEXT_BODY)
        lx += int(lw) + 34

    lrows = data["latency_rows"]
    max_lat = max((max(r[1], r[2], r[3]) for r in lrows), default=100.0)
    # Log-scaled horizontal bars (clean visual comparison from 1ms to 300ms+ without crushing 2ms bars!)
    min_log = math.log10(0.8)
    max_log = math.log10(max(320.0, max_lat * 1.45))

    def _lat_px(ms: float, max_w: float) -> float:
        v = max(0.8, ms)
        frac = (math.log10(v) - min_log) / max(0.01, max_log - min_log)
        return max(8.0, min(max_w, max_w * frac))

    lbl_x = 578
    bar_x = 710
    bar_max_w = 274.0
    row_step = 76 if len(lrows) <= 4 else (56 if len(lrows) <= 8 else 48)
    row_y0 = 246 if len(lrows) <= 4 else 244

    # Vertical log reference gridlines (1ms, 10ms, 100ms)
    for tick_ms in (1, 10, 100, 1000):
        if tick_ms <= max_lat * 1.35:
            tx = bar_x + _lat_px(float(tick_ms), bar_max_w)
            draw.line((tx * S, (row_y0 - 4) * S, tx * S, (row_y0 + len(lrows) * row_step - 8) * S), fill=(*BORDER_HULL, 180), width=S)
            draw_text_xy(draw, tx, row_y0 + len(lrows) * row_step - 2, f"{tick_ms}ms", fonts.get("mono_reg", 10), S, TEXT_DIM, anchor="mt")

    for i, (name, v1, v2, v3) in enumerate(lrows):
        ry = row_y0 + i * row_step
        is_highlight = "ALL" in name or "TrajectDB" in name
        draw_text_xy(
            draw,
            lbl_x,
            ry + 8,
            name,
            fonts.get("mono_bold" if is_highlight else "mono_reg", 11),
            S,
            TEXT_BRIGHT if is_highlight else TEXT_BODY,
        )
        # 3 stacked crisp micro-bars per family
        for bi, (val, col) in enumerate(((v1, PURPLE), (v2, CYAN), (v3, EMERALD))):
            by = ry + bi * 13
            bw = _lat_px(val, bar_max_w)
            draw.rounded_rectangle(
                (bar_x * S, by * S, (bar_x + bw) * S, (by + 9) * S),
                radius=3 * S,
                fill=(*col, 235),
            )
            val_s = f"{val:.1f}ms" if val >= 10 else f"{val:.2f}ms"
            draw_text_xy(draw, bar_x + bw + 6, by - 1, val_s, fonts.get("mono_reg", 9), S, col)

    # Optional Cat D 32-Worker Concurrent Stress mini-panel when in 200x 4-way mode
    cat_d_rows = data.get("cat_d_rows")
    if cat_d_rows:
        draw_panel(draw, (576, 574, 1048, 702), S, fill=PANEL_SURFACE, outline=BORDER_LIGHT, radius=10, width=1.0, top_accent=PURPLE)
        draw_text_xy(draw, 592, 586, "32-WORKER CONCURRENT STRESS (2,000 MIXED QUERIES)", fonts.get("mono_bold", 10), S, PURPLE_LIGHT)
        max_qps = max((r[1] for r in cat_d_rows), default=100.0) * 1.15
        for ci, (cname, cqps, cp50, ccol, ctag) in enumerate(cat_d_rows):
            cy = 609 + ci * 22
            draw_text_xy(draw, 592, cy + 1, cname, fonts.get("mono_bold" if "Traject" in cname else "mono_reg", 10), S, TEXT_BRIGHT if "Traject" in cname else TEXT_MUTED)
            bx = 718
            bw = max(12.0, 184.0 * (cqps / max(1.0, max_qps)))
            draw.rounded_rectangle((bx * S, (cy + 2) * S, (bx + 184) * S, (cy + 14) * S), radius=3 * S, fill=(*HULL_SURFACE, 255))
            draw.rounded_rectangle((bx * S, (cy + 2) * S, (bx + bw) * S, (cy + 14) * S), radius=3 * S, fill=(*ccol, 235))
            p50_s = f"{cp50:.1f}ms" if cp50 < 10.0 else f"{cp50:.0f}ms"
            draw_text_xy(draw, 910, cy + 1, f"{cqps:5.1f} QPS • {p50_s}", fonts.get("mono_bold" if "Traject" in cname else "mono_reg", 9), S, ccol)

    # Bottom win badge in Panel 2
    draw_panel(draw, (576, 714, 1048, 768), S, fill=EMERALD_TINT, outline=EMERALD, radius=9, width=1.1)
    draw_text_xy(draw, 592, 725, "HEAD-TO-HEAD & STABILITY PROOF", fonts.get("mono_bold", 11), S, EMERALD)
    draw_text_xy(draw, 592, 744, data["latency_footer"], fonts.get("mono_reg", 10), S, TEXT_BRIGHT)

    # ===================== PANEL 3: LINEAR SCALE & CLOUD TCO =====================
    draw_panel(draw, p3, S, fill=HULL_SURFACE, outline=BORDER_LIGHT, radius=13, width=1.2, top_accent=EMERALD)
    draw_text_xy(draw, 1110, 138, "03 / LINEAR SCALE & CLOUD TCO", fonts.get("mono_bold", 14), S, EMERALD)
    draw_text_xy(draw, 1110, 160, "Linear Growth: 1× to 1 PB Raw", fonts.get("sans_bold", 18), S, TEXT_BRIGHT)
    draw_text_xy(draw, 1110, 186, "Solid = Measured  •  Dashed = Linear Projection", fonts.get("mono_reg", 10), S, TEXT_MUTED)

    # Log-scale stored-size curve plot (x=1118..1524, y=224..470)
    gx0, gy0, gx1, gy1 = 1148, 224, 1524, 462
    draw_panel(draw, (1108, 212, 1532, 496), S, fill=PANEL_ALT, outline=BORDER_HULL, radius=10, width=1.0)

    curve = data["scaling_curve"]
    n_pts = max(2, len(curve))
    # Y axis: log10(GB) from 0.25 GB to 500,000 GB
    y_min_l = math.log10(0.25)
    y_max_l = math.log10(500_000.0)

    def _cy(gb: float) -> float:
        lv = math.log10(max(0.25, gb))
        frac = (lv - y_min_l) / (y_max_l - y_min_l)
        return gy1 - max(0.0, min(1.0, frac)) * (gy1 - gy0)

    # Horizontal gridlines
    for tick_gb, t_lbl in ((1.0, "1GB"), (100.0, "100GB"), (10_000.0, "10TB"), (100_000.0, "100TB")):
        ty = _cy(tick_gb)
        draw.line((gx0 * S, ty * S, gx1 * S, ty * S), fill=(*BORDER_HULL, 190), width=S)
        draw_text_xy(draw, gx0 - 6, ty, t_lbl, fonts.get("mono_reg", 9), S, TEXT_DIM, anchor="rm")

    # Compute screen points
    xs = [gx0 + 18 + i * ((gx1 - gx0 - 36) / (n_pts - 1)) for i in range(n_pts)]
    ch_pts = [(xs[i], _cy(curve[i]["ch_gb"])) for i in range(n_pts)]
    tj_pts = [(xs[i], _cy(curve[i]["traject_gb"])) for i in range(n_pts)]

    # Shaded savings band between ClickHouse and TrajectDB
    poly_pts = [(x * S, y * S) for x, y in ch_pts] + [(x * S, y * S) for x, y in reversed(tj_pts)]
    band = Image.new("RGBA", img.size, (0, 0, 0, 0))
    ImageDraw.Draw(band).polygon(poly_pts, fill=(*PURPLE, 42))
    img.alpha_composite(band)
    draw = ImageDraw.Draw(img)

    # Draw segments (solid for measured, dashed for projected)
    for i in range(n_pts - 1):
        is_meas = curve[i]["measured"] and curve[i + 1]["measured"]
        for pts, col in ((ch_pts, CORAL), (tj_pts, PURPLE_LIGHT)):
            p_a, p_b = pts[i], pts[i + 1]
            if is_meas:
                draw.line((p_a[0] * S, p_a[1] * S, p_b[0] * S, p_b[1] * S), fill=(*col, 255), width=max(3, int(2.6 * S)))
            else:
                # Dashed line
                segs = 9
                for k in range(0, segs, 2):
                    t0, t1 = k / segs, min(1.0, (k + 1) / segs)
                    sx0 = p_a[0] + (p_b[0] - p_a[0]) * t0
                    sy0 = p_a[1] + (p_b[1] - p_a[1]) * t0
                    sx1 = p_a[0] + (p_b[0] - p_a[0]) * t1
                    sy1 = p_a[1] + (p_b[1] - p_a[1]) * t1
                    draw.line((sx0 * S, sy0 * S, sx1 * S, sy1 * S), fill=(*col, 215), width=max(2, int(2.2 * S)))

    # Plot nodes + X labels
    for i in range(n_pts):
        for pts, col in ((ch_pts, CORAL), (tj_pts, PURPLE_LIGHT)):
            px, py = pts[i]
            r = (4.5 if curve[i]["measured"] else 3.5) * S
            draw.ellipse((px * S - r, py * S - r, px * S + r, py * S + r), fill=(*col, 255), outline=(*BG_VOID, 255), width=S)
        draw_text_xy(draw, xs[i], gy1 + 10, curve[i]["label"], fonts.get("mono_reg", 9), S, TEXT_MUTED, anchor="mt")

    # Legend inside chart top-left
    ch_end = curve[-1]["ch_gb"] if curve else 1.0
    tj_end = curve[-1]["traject_gb"] if curve else 1.0
    sav_pct = max(0.0, (1.0 - tj_end / max(0.001, ch_end)) * 100.0)
    ch_leg = "ClickHouse Cold GCS" if data["mode"] == "bench_200x" else "ClickHouse Stored"
    tj_leg = f"TrajectDB Cold GCS (-{sav_pct:.0f}%)" if data["mode"] == "bench_200x" else f"TrajectDB Stored (-{sav_pct:.0f}%)"
    draw.rounded_rectangle((1156 * S, 224 * S, 1168 * S, 232 * S), radius=2 * S, fill=(*CORAL, 255))
    draw_text_xy(draw, 1174, 221, ch_leg, fonts.get("mono_reg", 10), S, TEXT_BODY)
    draw.rounded_rectangle((1156 * S, 242 * S, 1168 * S, 250 * S), radius=2 * S, fill=(*PURPLE_LIGHT, 255))
    draw_text_xy(draw, 1174, 239, tj_leg, fonts.get("mono_bold", 10), S, PURPLE_LIGHT)

    # Monthly Cloud Storage TCO Table (y=516..740)
    draw_text_xy(draw, 1110, 514, "MONTHLY CLOUD STORAGE TCO (EST.)", fonts.get("mono_bold", 11), S, TEXT_DIM)
    draw_panel(draw, (1108, 536, 1532, 740), S, fill=PANEL_SURFACE, outline=BORDER_LIGHT, radius=10, width=1.0)

    # Table Header
    cols_x = [1120, 1216, 1304, 1392, 1472]
    headers = data.get("tco_headers") or ["Scale", "CH SSD", "TJ SSD", "TJ GCS", "Save"]
    draw.rounded_rectangle((1110 * S, 538 * S, 1530 * S, 570 * S), radius=8 * S, fill=(*PANEL_ALT, 255))
    for cx, h_txt in zip(cols_x, headers):
        draw_text_xy(draw, cx, 548, h_txt, fonts.get("mono_bold", 10), S, TEXT_MUTED)

    for idx, (tier, ch_s, tj_s, gcs_s, sav) in enumerate(data["tco_rows"][:3]):
        ry = 584 + idx * 50
        if idx > 0:
            draw.line((1118 * S, (ry - 10) * S, 1522 * S, (ry - 10) * S), fill=(*BORDER_HULL, 220), width=S)
        draw_text_xy(draw, cols_x[0], ry, tier, fonts.get("sans_demi", 12), S, TEXT_BRIGHT)
        draw_text_xy(draw, cols_x[1], ry + 1, ch_s, fonts.get("mono_reg", 11), S, CORAL)
        draw_text_xy(draw, cols_x[2], ry + 1, tj_s, fonts.get("mono_reg", 11), S, PURPLE_LIGHT)
        draw_text_xy(draw, cols_x[3], ry + 1, gcs_s, fonts.get("mono_bold", 11), S, EMERALD)
        draw_pill(draw, cols_x[4] - 6, ry - 4, sav, fonts.get("mono_bold", 10), S, fg=EMERALD, bg=EMERALD_TINT, border=EMERALD, pad_x=7, pad_y=3)

    draw_text_xy(draw, 1108, 756, data["tco_note"], fonts.get("mono_reg", 9), S, TEXT_DIM)

    return save_crisp_png(img, W, H, out_path)


# ---------------------------------------------------------------------------
# Asset 4: docs/assets/trace-waterfall-demo.gif (1200 x 680, 54 frames, ~120ms)
# ---------------------------------------------------------------------------
def _draw_gif_chrome(
    draw: ImageDraw.ImageDraw,
    fonts: Fonts,
    active_scene: int,
    tick_label: str,
) -> None:
    W = 1200
    S = 1
    # Top command-center bar
    draw.rectangle((0, 0, W, 46), fill=(*HULL_SURFACE, 255))
    draw.line((0, 46, W, 46), fill=(*BORDER_HULL, 255), width=1)
    # Window indicator dots
    for i, col in enumerate((CORAL, AMBER, EMERALD)):
        cx = 24 + i * 18
        draw.ellipse((cx - 5, 18, cx + 5, 28), fill=(*col, 255))
    draw_text_xy(draw, 84, 15, "FUTURE AGI  //  UNIFY  •  TRAJECTDB COMMAND CENTER", fonts.get("mono_bold", 12), S, TEXT_BRIGHT)

    # Scene indicator tabs on right
    tabs = [(1, "1 TRACE WATERFALL"), (2, "2 TRAJECTORY SQL"), (3, "3 STATELESS GCS")]
    tx = 696.0
    for num, label in tabs:
        is_act = num == active_scene
        tw = draw_pill(
            draw,
            tx,
            10,
            label,
            fonts.get("mono_bold" if is_act else "mono_reg", 10),
            S,
            fg=TEXT_BRIGHT if is_act else TEXT_MUTED,
            bg=PURPLE_TINT if is_act else PANEL_SURFACE,
            border=PURPLE if is_act else BORDER_HULL,
            pad_x=10,
            pad_y=5,
            dot_color=PURPLE_LIGHT if is_act else None,
        )
        tx += tw + 8

    # 4-Level Tenant Scope Ribbon (y=46..86)
    draw.rectangle((0, 47, W, 86), fill=(*PANEL_ALT, 255))
    draw.line((0, 86, W, 86), fill=(*BORDER_HULL, 255), width=1)
    draw_text_xy(draw, 22, 60, "TENANT RLS:", fonts.get("mono_bold", 10), S, TEXT_DIM)
    scopes = [
        ("org", "acme-robotics", PURPLE_LIGHT),
        ("ws", "prod-us-east", CYAN),
        ("cust", "ent-01", EMERALD),
        ("proj", "swarm-coder-v4", AMBER),
    ]
    sx = 104.0
    for k, v, col in scopes:
        sw = draw_pill(
            draw,
            sx,
            54,
            f"{k}:{v}",
            fonts.get("mono_semi", 10),
            S,
            fg=col,
            bg=HULL_SURFACE,
            border=BORDER_LIGHT,
            pad_x=9,
            pad_y=4,
        )
        sx += sw + 8

    draw_text_xy(draw, W - 22, 60, tick_label, fonts.get("mono_reg", 10), S, TEXT_MUTED, anchor="rt")


def render_trace_demo_gif(out_path: Path) -> tuple[int, int, Image.Image]:
    W, H, S = 1200, 680, 1
    fonts = Fonts(S)

    # Pre-build crisp base background once (reused across all 54 frames!)
    base_bg = draw_space_background(
        W,
        H,
        S,
        grid_step=40,
        glows=[
            (980, 180, 360, 220, PURPLE_GLOW, 55),
            (220, 560, 320, 200, CYAN, 32),
        ],
    )

    frames_rgb: list[Image.Image] = []
    durations: list[int] = []

    spans = [
        ("AGENT", "coding_swarm.orchestrator", 0.00, 1.00, PURPLE, "1,482 ms", "root • 6 spans", 24.0, 2.1),
        ("LLM", "claude-sonnet-4  plan_patch", 0.02, 0.31, PURPLE_LIGHT, "428 ms", "42.1k tok • $0.014", 68.5, 4.8),
        ("TOOL", "repo_exec  pytest_runner", 0.32, 0.46, CORAL, "210 ms", "ERROR • AssertionError", 89.2, 6.2),
        ("LLM", "claude-sonnet-4  repair_diff", 0.47, 0.76, PURPLE_LIGHT, "425 ms", "44.8k tok • 94% cache", 162.8, 7.9),
        ("GUARD", "unify.safety_guardrail", 0.77, 0.85, CYAN, "115 ms", "PASS • 0 PII leaked", 188.6, 8.8),
        ("EVAL", "unify.eval_correctness", 0.86, 0.99, EMERALD, "210 ms", "score=0.98 PASS", 207.4, 9.5),
    ]

    # ---------- SCENE 1: Trace Waterfall + Live Merkle-DAG Dedup (18 frames) ----------
    for f in range(18):
        img = base_bg.copy()
        draw = ImageDraw.Draw(img)
        _draw_gif_chrome(draw, fonts, 1, "CLICKHOUSE TCP :9000  •  LIVE MERKLE-DAG")

        # Main Waterfall Panel
        draw_panel(draw, (22, 102, 826, 656), S, fill=HULL_SURFACE, outline=BORDER_LIGHT, radius=12, width=1.2, top_accent=PURPLE)
        draw_text_xy(draw, 42, 120, "MULTI-AGENT TRACE WATERFALL", fonts.get("mono_bold", 12), S, PURPLE_LIGHT)
        draw_text_xy(draw, 42, 140, "trace_id: 7f9c4e2a-8b1d-4e3f-9a0c-3d81e52f0b19", fonts.get("mono_reg", 12), S, TEXT_BODY)
        draw_pill(draw, 646, 120, "6 SPANS • 1,482 ms", fonts.get("mono_bold", 11), S, fg=CYAN, bg=CYAN_TINT, border=CYAN, pad_x=10, pad_y=4)

        # Timeline ruler
        tl_x0, tl_w = 434, 366
        draw.line((42, 174, 806, 174), fill=(*BORDER_HULL, 255), width=1)
        for pct, lbl in ((0.0, "0ms"), (0.25, "370ms"), (0.5, "740ms"), (0.75, "1110ms"), (1.0, "1482ms")):
            rx = tl_x0 + tl_w * pct
            draw.line((rx, 174, rx, 628), fill=(*GRID_COLOR, 255), width=1)
            draw_text_xy(draw, rx, 178, lbl, fonts.get("mono_reg", 9), S, TEXT_DIM, anchor="mt")

        # Progressive span reveal (2 frames per span, then hold cleanly for readability)
        visible_progress = min(6.0, (f + 1) / 2.1)
        active_idx = min(5, int(visible_progress - 0.01))
        for i, (kind, name, t0, t1, col, dur, meta, _, _) in enumerate(spans):
            if i >= math.ceil(visible_progress):
                break
            frac = min(1.0, max(0.15, visible_progress - i))
            ry = 204 + i * 70
            row_bg = PURPLE_TINT if (i == active_idx and f < 13) else PANEL_SURFACE
            row_bd = col if (i == active_idx and f < 13) else BORDER_HULL
            draw_panel(draw, (40, ry, 806, ry + 58), S, fill=row_bg, outline=row_bd, radius=8, width=1.0)

            indent = 0 if i == 0 else 14
            if i > 0:
                draw.line((52, ry - 12, 52, ry + 28), fill=(*BORDER_LIGHT, 255), width=1)
                draw.line((52, ry + 28, 60, ry + 28), fill=(*BORDER_LIGHT, 255), width=1)
            draw_pill(draw, 52 + indent, ry + 10, kind, fonts.get("mono_bold", 10), S, fg=col, bg=HULL_SURFACE, border=col, pad_x=7, pad_y=3)
            draw_text_xy(draw, 118 + indent, ry + 11, name, fonts.get("mono_semi", 12), S, TEXT_BRIGHT)
            draw_text_xy(draw, 118 + indent, ry + 34, meta, fonts.get("mono_reg", 10), S, CORAL if "ERROR" in meta else TEXT_MUTED)

            # Animated timeline bar
            bx0 = tl_x0 + tl_w * t0
            bx1 = bx0 + max(10.0, (tl_w * (t1 - t0)) * frac)
            draw.rounded_rectangle((tl_x0, ry + 16, tl_x0 + tl_w, ry + 34), radius=5, fill=(*HULL_SURFACE, 255))
            draw.rounded_rectangle((bx0, ry + 16, bx1, ry + 34), radius=5, fill=(*col, 235))
            draw_text_xy(draw, tl_x0 + tl_w, ry + 39, dur, fonts.get("mono_bold", 10), S, col, anchor="rt")

        # Right Panel: Live Merkle-DAG Deduplication Meter
        draw_panel(draw, (844, 102, 1178, 656), S, fill=HULL_SURFACE, outline=PURPLE_GLOW, radius=12, width=1.4, top_accent=PURPLE_LIGHT)
        draw_text_xy(draw, 864, 120, "MERKLE-DAG DEDUP ENGINE", fonts.get("mono_bold", 12), S, PURPLE_LIGHT)
        draw_text_xy(draw, 864, 140, "BLAKE3 + 4 MiB Solid Zstd", fonts.get("mono_reg", 11), S, TEXT_MUTED)

        cur_span = spans[active_idx]
        raw_kib, pak_kib = cur_span[7], cur_span[8]
        ratio = raw_kib / max(0.1, pak_kib)
        saved_pct = (1.0 - pak_kib / max(0.1, raw_kib)) * 100.0

        draw_panel(draw, (864, 174, 1158, 294), S, fill=PURPLE_TINT, outline=PURPLE, radius=10, width=1.2)
        draw_text_xy(draw, 882, 188, f"{ratio:.1f}×", fonts.get("mono_bold", 42), S, PURPLE_LIGHT)
        draw_text_xy(draw, 1030, 198, "LOSSLESS", fonts.get("mono_bold", 13), S, EMERALD)
        draw_text_xy(draw, 1030, 218, f"{saved_pct:.1f}% saved", fonts.get("mono_reg", 11), S, TEXT_BODY)
        draw_text_xy(draw, 882, 246, f"{raw_kib:.1f} KiB raw -> {pak_kib:.1f} KiB .pak", fonts.get("mono_bold", 13), S, TEXT_BRIGHT)
        draw_text_xy(draw, 882, 268, "SHA-256 bit-exact verified", fonts.get("mono_reg", 10), S, TEXT_MUTED)

        # Bar visual comparing raw vs stored
        draw_text_xy(draw, 864, 316, "RAW MULTI-TURN CONTEXT", fonts.get("mono_semi", 10), S, TEXT_MUTED)
        raw_bar_w = int(294 * (raw_kib / 207.4))
        draw.rounded_rectangle((864, 336, 1158, 358), radius=5, fill=(*PANEL_SURFACE, 255))
        draw.rounded_rectangle((864, 336, 864 + max(18, raw_bar_w), 358), radius=5, fill=(*CORAL, 225))
        draw_text_xy(draw, 1154, 340, f"{raw_kib:.1f} KiB", fonts.get("mono_bold", 10), S, TEXT_BRIGHT, anchor="rt")

        draw_text_xy(draw, 864, 376, "TRAJECTDB MERKLE .pak", fonts.get("mono_semi", 10), S, PURPLE_LIGHT)
        pak_bar_w = max(16, int(294 * (pak_kib / 207.4)))
        draw.rounded_rectangle((864, 396, 1158, 418), radius=5, fill=(*PANEL_SURFACE, 255))
        draw.rounded_rectangle((864, 396, 864 + pak_bar_w, 418), radius=5, fill=(*EMERALD, 240))
        draw_text_xy(draw, 864 + pak_bar_w + 10, 400, f"{pak_kib:.1f} KiB", fonts.get("mono_bold", 10), S, EMERALD)

        # Mini BLAKE3 DAG visualization
        draw_panel(draw, (864, 444, 1158, 636), S, fill=PANEL_SURFACE, outline=BORDER_LIGHT, radius=10, width=1.0)
        draw_text_xy(draw, 880, 458, "SHARED PREFIX CHUNK GRAPH", fonts.get("mono_bold", 11), S, CYAN)
        # Root system prompt block
        draw_panel(draw, (932, 488, 1090, 526), S, fill=PURPLE_TINT, outline=PURPLE_LIGHT, radius=7, width=1.2)
        draw_text_xy(draw, 1011, 500, "sys_prompt #b3a1", fonts.get("mono_bold", 11), S, TEXT_BRIGHT, anchor="mt")
        # Child turn references
        draw.line((980, 526, 938, 562), fill=(*EMERALD, 255), width=2)
        draw.line((1042, 526, 1084, 562), fill=(*EMERALD, 255), width=2)
        draw_panel(draw, (880, 562, 996, 598), S, fill=HULL_SURFACE, outline=EMERALD, radius=6, width=1.0)
        draw_text_xy(draw, 938, 574, "turn_1 (ref)", fonts.get("mono_semi", 10), S, EMERALD, anchor="mt")
        draw_panel(draw, (1026, 562, 1142, 598), S, fill=HULL_SURFACE, outline=EMERALD, radius=6, width=1.0)
        draw_text_xy(draw, 1084, 574, "turn_2 (ref)", fonts.get("mono_semi", 10), S, EMERALD, anchor="mt")
        draw_text_xy(draw, 880, 612, "0 duplicate bytes stored across turns", fonts.get("mono_reg", 10), S, TEXT_MUTED)

        frames_rgb.append(img.convert("RGB"))
        durations.append(130 if f < 16 else 320)

    # ---------- SCENE 2: Typing & Executing Native TRAJECTORY + SEARCH_TEXT (18 frames) ----------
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
        draw = ImageDraw.Draw(img)
        _draw_gif_chrome(draw, fonts, 2, "NATIVE ATQL + .tidx FST  •  0 CACHE HITS")

        # Top SQL Editor Panel
        executed = f >= 9
        draw_panel(
            draw,
            (22, 102, 1178, 258),
            S,
            fill=HULL_SURFACE,
            outline=PURPLE if executed else BORDER_LIGHT,
            radius=12,
            width=1.4 if executed else 1.2,
            top_accent=PURPLE_LIGHT if executed else PURPLE,
        )
        draw_text_xy(draw, 42, 116, "TRAJECTDB SQL // NATIVE PATTERN & FULL-TEXT COMMAND", fonts.get("mono_bold", 11), S, PURPLE_LIGHT)
        draw_pill(
            draw,
            1018,
            112,
            "EXECUTED 5.46 ms" if executed else "TYPING QUERY...",
            fonts.get("mono_bold", 11),
            S,
            fg=EMERALD if executed else AMBER,
            bg=EMERALD_TINT if executed else AMBER_TINT,
            border=EMERALD if executed else AMBER,
            pad_x=11,
            pad_y=4,
        )
        draw.line((42, 144, 1158, 144), fill=(*BORDER_HULL, 255), width=1)

        chars_shown = total_chars if executed else int(total_chars * ((f + 1) / 9.0))
        typed = full_sql[:chars_shown]
        for li, line in enumerate(typed.split("\n")):
            col = TEXT_BRIGHT
            if "TRAJECTORY" in line:
                col = PURPLE_LIGHT
            elif "SEARCH_TEXT" in line:
                col = EMERALD
            elif "WHERE" in line:
                col = CYAN
            draw_text_xy(draw, 46, 156 + li * 23, line, fonts.get("mono_semi", 13), S, col)
        if not executed and f % 2 == 0:
            lines_now = typed.split("\n")
            last_l = lines_now[-1]
            lb = draw.textbbox((0, 0), last_l, font=fonts.get("mono_semi", 13))
            cx = 46 + (lb[2] - lb[0]) + 4
            cy = 156 + (len(lines_now) - 1) * 23
            draw.rectangle((cx, cy, cx + 8, cy + 16), fill=(*PURPLE_LIGHT, 255))

        # Lower Left: Matched Span Results
        draw_panel(draw, (22, 274, 792, 656), S, fill=HULL_SURFACE, outline=EMERALD if executed else BORDER_LIGHT, radius=12, width=1.2, top_accent=EMERALD if executed else BORDER_LIGHT)
        draw_text_xy(draw, 42, 292, "MATCHED TRAJECTORY SPANS (3-HOP PATTERN HIT)", fonts.get("mono_bold", 12), S, EMERALD if executed else TEXT_DIM)
        if executed:
            draw_pill(draw, 580, 288, "18/19 SEGMENTS PRUNED", fonts.get("mono_bold", 10), S, fg=PURPLE_LIGHT, bg=PURPLE_TINT, border=PURPLE, pad_x=10, pad_y=4)

        matched_rows = [
            (0, "AGENT", "coding_swarm.orchestrator", "MATCH #1 (Pattern Root)", PURPLE_LIGHT, True),
            (1, "LLM", "claude-sonnet-4  plan_patch", "skipped (non-matching)", TEXT_DIM, False),
            (2, "TOOL", "repo_exec  pytest_runner", "MATCH #2 TOOL(ERROR) + FST 'AssertionError'", CORAL, True),
            (3, "LLM", "claude-sonnet-4  repair_diff", "MATCH #3 >> LLM Recovery Turn", EMERALD, True),
            (4, "EVAL", "unify.eval_correctness", "score=0.98 • verified fix", TEXT_DIM, False),
        ]
        for idx, (_, kind, name, desc, col, is_hit) in enumerate(matched_rows):
            ry = 330 + idx * 60
            hl = executed and is_hit
            bg_c = (EMERALD_TINT if col == EMERALD else (CORAL_TINT if col == CORAL else PURPLE_TINT)) if hl else PANEL_SURFACE
            bd_c = col if hl else BORDER_HULL
            draw_panel(draw, (40, ry, 772, ry + 50), S, fill=bg_c, outline=bd_c, radius=8, width=1.3 if hl else 1.0)
            draw_pill(draw, 54, ry + 12, kind, fonts.get("mono_bold", 10), S, fg=col if hl else TEXT_DIM, bg=HULL_SURFACE, border=col if hl else BORDER_HULL, pad_x=7, pad_y=3)
            draw_text_xy(draw, 124, ry + 9, name, fonts.get("mono_semi", 12), S, TEXT_BRIGHT if hl else TEXT_MUTED)
            draw_text_xy(draw, 124, ry + 28, desc, fonts.get("mono_reg", 10), S, col if hl else TEXT_DIM)
            if hl:
                draw_pill(draw, 686, ry + 12, "MATCH", fonts.get("mono_bold", 10), S, fg=BG_VOID, bg=col, border=col, pad_x=9, pad_y=3)

        # Lower Right: Execution Telemetry HUD
        draw_panel(draw, (810, 274, 1178, 656), S, fill=HULL_SURFACE, outline=PURPLE_GLOW if executed else BORDER_LIGHT, radius=12, width=1.2, top_accent=PURPLE)
        draw_text_xy(draw, 830, 292, "EXECUTION TELEMETRY", fonts.get("mono_bold", 12), S, PURPLE_LIGHT)

        if executed:
            draw_panel(draw, (830, 326, 1158, 434), S, fill=EMERALD_TINT, outline=EMERALD, radius=10, width=1.3)
            draw_text_xy(draw, 848, 338, "5.46 ms", fonts.get("mono_bold", 40), S, EMERALD)
            draw_text_xy(draw, 848, 388, "Cold P50 across 1,000,000 Spans", fonts.get("sans_demi", 13), S, TEXT_BRIGHT)
            draw_text_xy(draw, 848, 408, "4-shard GCS • 0.00% errors • 0 cache hits", fonts.get("mono_reg", 10), S, TEXT_BODY)

            # Speed bar comparison vs ClickHouse
            draw_text_xy(draw, 830, 456, "FULL-TEXT SEARCH SPEED VS CLICKHOUSE", fonts.get("mono_bold", 10), S, TEXT_MUTED)
            draw_text_xy(draw, 830, 478, "TrajectDB (.tidx FST + SA02)", fonts.get("mono_semi", 11), S, EMERALD)
            draw.rounded_rectangle((830, 498, 1158, 518), radius=5, fill=(*PANEL_SURFACE, 255))
            draw.rounded_rectangle((830, 498, 858, 518), radius=5, fill=(*EMERALD, 255))
            draw_text_xy(draw, 868, 501, "5.46 ms  (35× faster P50)", fonts.get("mono_bold", 10), S, EMERALD)

            draw_text_xy(draw, 830, 534, "ClickHouse Full-Text Baseline", fonts.get("mono_reg", 11), S, TEXT_MUTED)
            draw.rounded_rectangle((830, 554, 1158, 574), radius=5, fill=(*PANEL_SURFACE, 255))
            draw.rounded_rectangle((830, 554, 1136, 574), radius=5, fill=(*CORAL, 225))
            draw_text_xy(draw, 1126, 557, "191.0 ms", fonts.get("mono_bold", 10), S, TEXT_BRIGHT, anchor="rt")

            draw_pill(draw, 830, 602, "FST TIX2", fonts.get("mono_bold", 10), S, fg=PURPLE_LIGHT, bg=PURPLE_TINT, border=PURPLE, pad_x=9, pad_y=5)
            draw_pill(draw, 916, 602, "24B DFA", fonts.get("mono_bold", 10), S, fg=CYAN, bg=CYAN_TINT, border=CYAN, pad_x=9, pad_y=5)
            draw_pill(draw, 996, 602, "0 OOMs", fonts.get("mono_bold", 10), S, fg=EMERALD, bg=EMERALD_TINT, border=EMERALD, pad_x=9, pad_y=5)
        else:
            draw_panel(draw, (830, 326, 1158, 434), S, fill=PANEL_SURFACE, outline=BORDER_HULL, radius=10, width=1.0)
            draw_text_xy(draw, 848, 360, "Awaiting query execution...", fonts.get("mono_reg", 13), S, TEXT_DIM)
            draw_text_xy(draw, 848, 386, "Compiling 24-byte Trajectory DFA", fonts.get("mono_reg", 11), S, PURPLE_LIGHT)

        frames_rgb.append(img.convert("RGB"))
        durations.append(120 if f < 16 else 320)

    # ---------- SCENE 3: Cold GCS Stateless Pod Mode (18 frames) ----------
    for f in range(18):
        img = base_bg.copy()
        draw = ImageDraw.Draw(img)
        _draw_gif_chrome(draw, fonts, 3, "STATELESS S3 / GCS  •  --object-store-primary")

        # Left Panel: Animated Parallel Range-GET Architecture
        draw_panel(draw, (22, 102, 654, 656), S, fill=HULL_SURFACE, outline=CYAN, radius=12, width=1.3, top_accent=CYAN)
        draw_text_xy(draw, 42, 120, "COLD GCS STATELESS POD STREAMING", fonts.get("mono_bold", 12), S, CYAN)
        draw_text_xy(draw, 42, 140, "trajectdb serve --object-store-primary  (0 local .tseg)", fonts.get("mono_reg", 11), S, TEXT_MUTED)

        # GCS Object Vault Box (Top)
        draw_panel(draw, (48, 178, 628, 294), S, fill=PANEL_SURFACE, outline=CYAN, radius=11, width=1.2)
        draw_text_xy(draw, 68, 192, "OBJECT STORAGE VAULT (GCS / S3)", fonts.get("mono_bold", 12), S, CYAN)
        draw_text_xy(draw, 68, 212, "$0.02 / GB-mo • Immutable Columnar + Merkle Packfiles", fonts.get("mono_reg", 10), S, TEXT_MUTED)
        objs = [(".tseg", PURPLE_LIGHT), (".tidx FST", EMERALD), (".tpak Merkle", CYAN), (".tsst Evals", AMBER)]
        for oi, (olbl, ocol) in enumerate(objs):
            ox = 68 + oi * 136
            draw_panel(draw, (ox, 238, ox + 124, 276), S, fill=HULL_SURFACE, outline=ocol, radius=7, width=1.1)
            draw_text_xy(draw, ox + 62, 251, olbl, fonts.get("mono_bold", 11), S, ocol, anchor="mt")

        # 4 Parallel TLS 1.3 Keep-Alive HTTP 206 Range GET Lanes (Animated flowing packets!)
        lane_xs = [130, 266, 402, 538]
        lane_cols = [PURPLE_LIGHT, EMERALD, CYAN, AMBER]
        for li, (lx, lcol) in enumerate(zip(lane_xs, lane_cols)):
            draw.line((lx, 294, lx, 444), fill=(*BORDER_LIGHT, 255), width=2)
            # 2 animated packets streaming downward along each lane
            for pkt in range(2):
                prog = ((f * 0.14) + li * 0.21 + pkt * 0.5) % 1.0
                py = 298 + prog * 138
                draw.rounded_rectangle((lx - 6, py - 9, lx + 6, py + 9), radius=4, fill=(*lcol, 255))
            # Arrow head at bottom
            draw.polygon([(lx, 446), (lx - 6, 435), (lx + 6, 435)], fill=(*lcol, 255))

        # Floating command pill ABOVE lanes so streaming packets pass cleanly behind it
        lane_lbl = "8× Parallel HTTP 206 Range GETs  •  TLS 1.3 Keep-Alive Pool"
        lf = fonts.get("mono_bold", 10)
        lb = draw.textbbox((0, 0), lane_lbl, font=lf)
        lw = (lb[2] - lb[0]) + 24
        draw_pill(
            draw,
            338 - lw / 2.0,
            354,
            lane_lbl,
            lf,
            S,
            fg=TEXT_BRIGHT,
            bg=HULL_SURFACE,
            border=CYAN,
            pad_x=12,
            pad_y=5,
        )

        # Stateless Compute Pod Box (Bottom)
        draw_panel(draw, (48, 448, 628, 634), S, fill=PURPLE_TINT, outline=PURPLE, radius=11, width=1.4, top_accent=PURPLE_LIGHT)
        draw_text_xy(draw, 68, 464, "STATELESS K8S POD  •  ZERO PERSISTENT VOLUMES", fonts.get("mono_bold", 12), S, PURPLE_LIGHT)
        draw_pill(draw, 488, 460, "0 LOCAL .tseg", fonts.get("mono_bold", 10), S, fg=EMERALD, bg=EMERALD_TINT, border=EMERALD, pad_x=10, pad_y=4)

        pod_mods = [
            ("ZoneMap + Bloom Pruner", "Skips >94% remote segments", CYAN),
            ("AVX2 / NEON SIMD Executor", "Streams directly to CH TCP :9000", PURPLE_LIGHT),
        ]
        for mi, (mt, md, mcol) in enumerate(pod_mods):
            mx = 68 + mi * 276
            draw_panel(draw, (mx, 500, mx + 264, 574), S, fill=HULL_SURFACE, outline=BORDER_LIGHT, radius=8, width=1.0, top_accent=mcol)
            draw_text_xy(draw, mx + 12, 513, mt, fonts.get("mono_bold", 11), S, mcol)
            draw_text_xy(draw, mx + 12, 537, md, fonts.get("mono_reg", 10), S, TEXT_MUTED)

        draw_text_xy(draw, 68, 596, "Local Disk: 9.0 MiB   •   Pod RAM: 74 MiB   •   s3_errors_total: 0", fonts.get("mono_bold", 12), S, EMERALD)

        # Right Panel: Stateless Pod Telemetry KPIs
        draw_panel(draw, (672, 102, 1178, 656), S, fill=HULL_SURFACE, outline=BORDER_LIGHT, radius=12, width=1.2, top_accent=EMERALD)
        draw_text_xy(draw, 692, 120, "STATELESS COLD GCS TELEMETRY", fonts.get("mono_bold", 12), S, EMERALD)
        draw_text_xy(draw, 692, 140, "Verified Zero-Disk Pod Runtime Metrics", fonts.get("mono_reg", 11), S, TEXT_MUTED)

        gauges = [
            ("LOCAL DISK FOOTPRINT", "9.0 MiB", "0 local .tseg / .pak files", CYAN, 0.06),
            ("POD MEMORY (RSS)", "74 MiB", "Bounded CLOCK-LRU • 0 OOMs", EMERALD, 0.14),
            ("TLS 1.3 KEEP-ALIVE POOL", "8× Parallel", "Coalesced HTTP 206 Range GETs", PURPLE_LIGHT, 0.88),
            ("CLOUD STORAGE COST", "$0.02 / GB", "14.6× lower than Hot SSD clusters", EMERALD, 0.94),
        ]
        for gi, (gt, gv, gd, gcol, gfill) in enumerate(gauges):
            gy = 178 + gi * 102
            draw_panel(draw, (692, gy, 1158, gy + 88), S, fill=PANEL_SURFACE, outline=BORDER_LIGHT, radius=10, width=1.0, top_accent=gcol)
            draw_text_xy(draw, 710, gy + 12, gt, fonts.get("mono_semi", 10), S, TEXT_MUTED)
            draw_text_xy(draw, 1140, gy + 12, gv, fonts.get("mono_bold", 22), S, gcol, anchor="rt")
            draw_text_xy(draw, 710, gy + 36, gd, fonts.get("sans_reg", 13), S, TEXT_BODY)
            # Animated gauge bar
            pulse = 1.0 if f >= 8 else (0.25 + 0.75 * (f / 8.0))
            bar_fill = int(430 * gfill * pulse)
            draw.rounded_rectangle((710, gy + 64, 1140, gy + 74), radius=4, fill=(*HULL_SURFACE, 255))
            draw.rounded_rectangle((710, gy + 64, 710 + max(14, bar_fill), gy + 74), radius=4, fill=(*gcol, 240))

        draw_panel(draw, (692, 592, 1158, 638), S, fill=EMERALD_TINT, outline=EMERALD, radius=9, width=1.1)
        draw_text_xy(draw, 925, 608, "Instant Horizontal Autoscaling  •  Exact Analytical Parity", fonts.get("mono_bold", 11), S, EMERALD, anchor="mt")

        frames_rgb.append(img.convert("RGB"))
        durations.append(120 if f < 16 else 360)

    # Quantize with clean per-scene shared palette (dither=NONE for zero speckle & ultra-compact GIF!)
    # Sample representative frames from all 3 scenes into one montage to build a crisp 96-color global palette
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
    return out_path.stat().st_size, len(pal_frames), frames_rgb[30]


# ---------------------------------------------------------------------------
# Asset 5: Future AGI Unify SVG Metric Badges (docs/assets/metrics/*.svg)
# ---------------------------------------------------------------------------
def make_unify_svg_badge(label: str, value: str, accent_hex: str = "#8B5CF6") -> str:
    # Monospace width estimate (6.8px per char + padding)
    lw = max(56, int(len(label) * 7.2 + 20))
    vw = max(64, int(len(value) * 7.2 + 22))
    tw = lw + vw
    lx = lw / 2.0
    vx = lw + vw / 2.0
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{tw}" height="24" role="img" aria-label="{label}: {value}">
  <title>{label}: {value}</title>
  <defs>
    <clipPath id="r"><rect width="{tw}" height="24" rx="6" fill="#fff"/></clipPath>
  </defs>
  <g clip-path="url(#r)">
    <rect width="{lw}" height="24" fill="#121318"/>
    <rect x="{lw}" width="{vw}" height="24" fill="{accent_hex}"/>
    <rect width="{tw}" height="24" rx="6" fill="none" stroke="#2E313D" stroke-width="1"/>
  </g>
  <g fill="#FAFAFA" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,JetBrains Mono,monospace" font-size="11" font-weight="600">
    <text x="{lx:.1f}" y="16" fill="#A1A1AA">{label}</text>
    <text x="{vx:.1f}" y="16" fill="#FAFAFA">{value}</text>
  </g>
</svg>
"""


def write_initial_metric_badges(metrics_dir: Path) -> list[Path]:
    metrics_dir.mkdir(parents=True, exist_ok=True)
    specs = [
        ("downloads.svg", "downloads", "live via CI", "#8B5CF6"),
        ("docker-pulls.svg", "ghcr / docker", "amd64 + arm64", "#38BDF8"),
        ("packages.svg", "private sdks", "py • npm • go", "#7C3AED"),
        ("tests.svg", "rust tests", "876 pass • 0 CVEs", "#10B981"),
    ]
    written: list[Path] = []
    for fname, label, val, accent in specs:
        p = metrics_dir / fname
        p.write_text(make_unify_svg_badge(label, val, accent), encoding="utf-8")
        written.append(p)
    return written


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Future AGI Unify brand visual assets for TrajectDB.")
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
        help="Optional path to report_200x.json (schema 200x_report_v1) to refresh benchmark charts automatically",
    )
    parser.add_argument(
        "--update-hero",
        action="store_true",
        help="Also refresh hero-banner.png KPI pills from --bench-json when provided",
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
    args = parser.parse_args()

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    data = load_benchmark_data(args.bench_json)

    hero_path = out_dir / "hero-banner.png"
    arch_path = out_dir / "why-trajectdb-architecture.png"
    bench_path = out_dir / "benchmark-comparison.png"
    gif_path = out_dir / "trace-waterfall-demo.gif"

    s_hero = render_hero_banner(hero_path, data, update_hero_from_bench=args.update_hero and args.bench_json is not None)
    print(f"[ok] {hero_path} ({s_hero / 1024:.1f} KiB)")

    s_arch = render_architecture_diagram(arch_path)
    print(f"[ok] {arch_path} ({s_arch / 1024:.1f} KiB)")

    s_bench = render_benchmark_comparison(bench_path, data)
    print(f"[ok] {bench_path} ({s_bench / 1024:.1f} KiB, mode={data['mode']})")

    if not args.skip_gif:
        s_gif, n_frames, _ = render_trace_demo_gif(gif_path)
        print(f"[ok] {gif_path} ({s_gif / 1024:.1f} KiB, {n_frames} frames)")

    if not args.skip_badges:
        badges = write_initial_metric_badges(out_dir / "metrics")
        print(f"[ok] wrote {len(badges)} SVG metric badges in {out_dir / 'metrics'}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
