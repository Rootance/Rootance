#!/usr/bin/env python3
"""Regenerate every Rootance logo, icon and social card from one geometry.

Needs `hb-view` built with FreeType (HarfBuzz), `rsvg-convert` (librsvg) and `magick` (ImageMagick).
Run from anywhere: python3 -B brand/build.py
"""

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

BRAND = Path(__file__).resolve().parent
WEB = BRAND.parent / "apps/web"
ASSETS = WEB / "static/assets"
FONT = ASSETS / "fonts/space-grotesk-latin.woff2"

BASALT, TITANIUM, LINE = "#0B0D10", "#14181F", "#272D38"
BONE, SILVER, SLATE, GOLD = "#F0EFEA", "#A4AAB6", "#8B93A3", "#D9A441"
INK, INK_2, GOLD_LIGHT, GOLD_TEXT = "#0E1116", "#464E5D", "#B58222", "#946714"

# 0 = hollow fault-tolerance slot, 1 = active share, 2 = active gold share.
LATTICE = [
    [1, 1, 1, 1],
    [1, 0, 0, 1],
    [1, 1, 2, 0],
    [1, 0, 0, 2],
]
assert sum(v > 0 for row in LATTICE for v in row) == 11

# Solid R for 32 px and below: the same 4x4 lattice without gaps (12 units, 3 per cell).
COMPACT_BODY = "M0 0H12V6H9V3H3V6H6V9H3V12H0Z"
COMPACT_LEG = "M6 6H9L12 9V12H9L6 9Z"


def num(value):
    return f"{value:.2f}".rstrip("0").rstrip(".")


def lattice(ink, gold, hollow=0.28):
    """Lattice R in a 56-unit box (four 11-unit cells, three 4-unit gaps)."""
    cells = {0: [], 1: [], 2: []}
    for r, row in enumerate(LATTICE):
        for c, kind in enumerate(row):
            x, y = 15 * c, 15 * r
            if kind:
                cells[kind].append(f'<rect x="{x}" y="{y}" width="11" height="11" rx="1"/>')
            else:
                cells[0].append(
                    f'<rect x="{x + 0.75}" y="{y + 0.75}" width="9.5" height="9.5" rx="0.75"/>'
                )
    return (
        f'<g fill="none" stroke="{ink}" stroke-opacity="{hollow}" stroke-width="1.5">{"".join(cells[0])}</g>'
        f'<g fill="{ink}">{"".join(cells[1])}</g>'
        f'<g fill="{gold}">{"".join(cells[2])}</g>'
        f'<path d="M39 39L47 47" stroke="{gold}" stroke-width="4.2"/>'
    )


def compact(ink, gold):
    return f'<path fill="{ink}" d="{COMPACT_BODY}"/><path fill="{gold}" d="{COMPACT_LEG}"/>'


def outline(text, size, weight, tracking=0.0):
    """Return (path data, advance width) for text set on a baseline at y = 0."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "text.svg"
        subprocess.run(
            ["hb-view", "--face-loader=ft", "--font-size=1000", "--margin=0", "--output-format=svg",
             f"--variations=wght={weight}", f"--output-file={out}", str(FONT), text],
            check=True,
        )
        svg = out.read_text()
        advance = float(re.search(r'viewBox="0 0 ([\d.]+)', svg).group(1))
    glyphs = dict(re.findall(r'<g id="(glyph-[\d-]+)">\s*<path d="([^"]*)"', svg))
    uses = re.findall(r'<use xlink:href="#(glyph-[\d-]+)" x="([\d.-]+)" y="([\d.-]+)"', svg)
    scale = size / 1000
    parts = []
    for i, (glyph, gx, _) in enumerate(uses):
        dx = float(gx) * scale + i * tracking
        tokens = re.findall(r"[MLCZ]|-?[\d.]+", glyphs.get(glyph, ""))
        axis, piece = 0, []
        for token in tokens:
            if token.isalpha():
                piece.append(token)
                axis = 0
            else:
                value = float(token) * scale + (dx if axis % 2 == 0 else 0)
                piece.append(num(value))
                axis += 1
        parts.append(" ".join(piece))
    return re.sub(r" ?([MLCZ]) ?", r"\1", "".join(parts)), advance * scale + (len(uses) - 1) * tracking


def svg(view, body, label, title, size=None):
    width, height = size or view
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {num(view[0])} {num(view[1])}" '
        f'width="{num(width)}" height="{num(height)}" role="img" aria-label="{label}">\n'
        f"  <title>{title}</title>\n  {body}\n</svg>\n"
    )


def write(name, content):
    (BRAND / name).write_text(content)


def png(source, target, size):
    subprocess.run(
        ["rsvg-convert", "-w", str(size), "-o", str(BRAND / target), str(BRAND / source)], check=True
    )


def build_marks():
    title = "Rootance: Quorum R (11-of-16)"
    for name, ink, gold in (
        ("logo-mark.svg", BONE, GOLD),
        ("logo-mark-light.svg", INK, GOLD_LIGHT),
        ("logo-mark-mono.svg", "currentColor", "currentColor"),
    ):
        body = f'<g transform="translate(4 4)">{lattice(ink, gold)}</g>'
        write(name, svg((64, 64), body, "Rootance mark", title))
    for name, ink, gold in (
        ("logo-compact.svg", BONE, GOLD),
        ("logo-compact-light.svg", INK, GOLD_LIGHT),
        ("logo-compact-mono.svg", "currentColor", "currentColor"),
    ):
        write(name, svg((12, 12), compact(ink, gold), "Rootance mark", title, (48, 48)))

    plate = f'<rect width="16" height="16" rx="2" fill="{BASALT}"/><g transform="translate(2 2)">{compact(BONE, GOLD)}</g>'
    write("favicon.svg", svg((16, 16), plate, "Rootance icon", "Rootance", (64, 64)))
    square = f'<rect width="20" height="20" fill="{BASALT}"/><g transform="translate(4 4)">{compact(BONE, GOLD)}</g>'
    write("app-icon.svg", svg((20, 20), square, "Rootance icon", "Rootance", (180, 180)))
    avatar = f'<rect width="512" height="512" fill="{BASALT}"/><g transform="translate(124 124) scale(22)">{compact(BONE, GOLD)}</g>'
    write("avatar-github.svg", svg((512, 512), avatar, "Rootance avatar", "Rootance"))


def build_wordmarks():
    # Cap height is 0.7 em: name and tagline together span the 56-unit mark exactly.
    name, width = outline("Rootance", 46, 600, -0.9)
    tagline, _ = outline("ROOT OF TRUST", 12, 600, 2.6)
    pad, left = 11, 11 + 56 + 20
    view = (left + width + pad, 56 + 2 * pad)
    for file, ink, gold, sub in (
        ("wordmark-dark.svg", BONE, GOLD, GOLD),
        ("wordmark-light.svg", INK, GOLD_LIGHT, GOLD_TEXT),
    ):
        body = (
            f'<g transform="translate({pad} {pad})">{lattice(ink, gold)}</g>'
            f'<path transform="translate({left} {num(pad + 32.2)})" fill="{ink}" d="{name}"/>'
            f'<path transform="translate({left} {pad + 56})" fill="{sub}" d="{tagline}"/>'
        )
        write(file, svg(view, body, "Rootance, root of trust", "Rootance"))

    # Same outlines for the website header, set at 100 units per em.
    d, w = outline("Rootance", 100, 600, -2)
    (WEB / "src/lib/components/layout/wordmark.ts").write_text(
        "// Generated by brand/build.py. Space Grotesk 600 outlines, 100 units per em, baseline at y = 0.\n"
        f"export const WORDMARK_WIDTH = {num(w)}\n"
        f"export const WORDMARK_PATH =\n\t'{d}'\n"
    )


def build_card():
    title_1, _ = outline("Trust a quorum,", 80, 600, -2.6)
    title_2, _ = outline("not a key vault.", 80, 600, -2.6)
    sub_1, _ = outline("An open-source, post-quantum root of trust.", 27, 400)
    sub_2, _ = outline("At least 11 of 16 nodes must agree to sign.", 27, 400)
    name, _ = outline("Rootance", 34, 600, -0.7)
    url, url_w = outline("rootance.org", 24, 500)
    stage, _ = outline("Pre-testnet prototype", 24, 400)

    size, cx, cy = 364, 930, 315
    pitch, side = size / 10, size / 10 * 0.71
    field = []
    for r in range(-9, 10):
        for c in range(-6, 8):
            depth = max(abs(c), abs(r)) - 5
            if depth < 1:
                continue
            wave = abs((c * 37 + r * 61 + c * r * 13) % 11) / 10
            alpha = (0.03 + 0.09 * wave * wave) * max(0, 1.15 - depth / 6) * (0.4 if c < -5 else 1)
            if alpha > 0.01:
                field.append(
                    f'<rect x="{num(cx + c * pitch - side / 2)}" y="{num(cy + r * pitch - side / 2)}" '
                    f'width="{num(side)}" height="{num(side)}" fill-opacity="{alpha:.3f}"/>'
                )

    def text(d, x, y, fill):
        return f'<path transform="translate({num(x)} {num(y)})" fill="{fill}" d="{d}"/>'

    body = (
        f'<rect width="1200" height="630" fill="{BASALT}"/>'
        f'<g fill="{BONE}">{"".join(field)}</g>'
        f'<g transform="translate({num(cx - size / 2)} {num(cy - size / 2)}) scale({num(size / 56)})">{lattice(BONE, GOLD, 0.24)}</g>'
        f'<g transform="translate(80 72) scale(3)">{compact(BONE, GOLD)}</g>'
        + text(name, 130, 102, BONE)
        + text(title_1, 77, 284, BONE)
        + text(title_2, 77, 372, BONE)
        + text(sub_1, 80, 434, SILVER)
        + text(sub_2, 80, 471, SILVER)
        + text(url, 80, 558, GOLD)
        + text(stage, 80 + url_w + 28, 558, SLATE)
    )
    write("og-card.svg", svg((1200, 630), body, "Rootance: Trust a quorum, not a key vault.", "Rootance: Trust a quorum, not a key vault."))


def build_x_profile():
    """X (Twitter) avatar and header, composed as a pair.

    X asks for a 1500x500 header but also shows it at 2.5:1, so the canvas is 1500x600 and
    everything that matters stays inside y = 50..550. The avatar covers the lower left corner,
    up to about x = 385 and y = 380: sixteen traces leave from behind it, one per node.
    """
    avatar = (
        f'<rect width="400" height="400" fill="{BASALT}"/>'
        f'<g transform="translate(74 74) scale(4.5)">{lattice(BONE, GOLD, 0.34)}</g>'
    )
    write("avatar-x.svg", svg((400, 400), avatar, "Rootance avatar", "Rootance"))

    pitch, side, left, top = 24, 16, 1072, 52
    # One entry per node: (grid row of its cell, kind). 11 active, 5 hollow, as in LATTICE.
    nodes = [
        (13, 1), (10, 1), (12, 0), (6, 1), (8, 1), (11, 1), (4, 0), (2, 1),
        (9, 2), (5, 0), (7, 1), (1, 1), (10, 0), (5, 2), (11, 0), (3, 1),
    ]
    assert sum(kind > 0 for _, kind in nodes) == 11 and len(nodes) == 16

    field = []
    for row in range(-3, 24):
        for col in range(-46, 19):
            x, y = left + col * pitch, top + row * pitch
            if 0 <= col < 16 and row >= nodes[col][0]:
                continue
            wave = abs((col * 37 + row * 61 + col * row * 13) % 11) / 10
            near = max(0.0, 1 - max(0, -col) / 5) * max(0.0, 1 - max(0, row - 9) / 6)
            alpha = (0.025 + 0.085 * wave * wave) * near
            if alpha > 0.006:
                field.append(
                    f'<rect x="{x}" y="{y}" width="{side}" height="{side}" rx="1" fill-opacity="{alpha:.3f}"/>'
                )

    traces, cells = {0: [], 1: [], 2: []}, {0: [], 1: [], 2: []}
    for i, (row, kind) in enumerate(nodes):
        x, y = left + i * pitch, top + row * pitch
        lane = 436 + i * 7
        traces[kind].append(f"M211 {lane}H{x + side // 2 - 24}l24 -24V{y + side}")
        if kind:
            cells[kind].append(f'<rect x="{x}" y="{y}" width="{side}" height="{side}" rx="1"/>')
        else:
            cells[0].append(f'<rect x="{x + 1}" y="{y + 1}" width="{side - 2}" height="{side - 2}" rx="1"/>')

    title_1, _ = outline("Trust a quorum,", 84, 600, -2.8)
    title_2, _ = outline("not a key vault.", 84, 600, -2.8)
    body = (
        f'<rect width="1500" height="600" fill="{BASALT}"/>'
        f'<g fill="{BONE}">{"".join(field)}</g>'
        f'<g fill="none" stroke-width="2">'
        f'<path stroke="{BONE}" stroke-opacity="0.13" d="{"".join(traces[0])}"/>'
        f'<path stroke="{BONE}" stroke-opacity="0.42" d="{"".join(traces[1])}"/>'
        f'<path stroke="{GOLD}" d="{"".join(traces[2])}"/></g>'
        f'<g fill="{BASALT}" stroke="{BONE}" stroke-opacity="0.45" stroke-width="2">{"".join(cells[0])}</g>'
        f'<g fill="{BONE}">{"".join(cells[1])}</g>'
        f'<g fill="{GOLD}">{"".join(cells[2])}</g>'
        f'<path transform="translate(420 228)" fill="{BONE}" d="{title_1}"/>'
        f'<path transform="translate(420 320)" fill="{BONE}" d="{title_2}"/>'
    )
    label = "Trust a quorum, not a key vault. Eleven of sixteen nodes are connected."
    write("x-banner.svg", svg((1500, 600), body, label, "Rootance: Trust a quorum, not a key vault."))


def build_rasters():
    png("logo-mark.svg", "logo-mark-1024.png", 1024)
    png("favicon.svg", "favicon-16x16.png", 16)
    png("favicon.svg", "favicon-32x32.png", 32)
    png("app-icon.svg", "apple-touch-icon.png", 180)
    png("avatar-github.svg", "github-avatar.png", 512)
    png("og-card.svg", "og-card.png", 1200)
    png("avatar-x.svg", "x-avatar.png", 400)
    png("x-banner.svg", "x-banner.png", 1500)
    with tempfile.TemporaryDirectory() as tmp:
        sizes = []
        for size in (16, 32, 48):
            target = Path(tmp) / f"{size}.png"
            subprocess.run(["rsvg-convert", "-w", str(size), "-o", str(target), str(BRAND / "favicon.svg")], check=True)
            sizes.append(str(target))
        subprocess.run(["magick", *sizes, str(BRAND / "favicon.ico")], check=True)
    for name in ("favicon.svg", "favicon-32x32.png", "favicon.ico", "apple-touch-icon.png", "logo-mark.svg", "og-card.png"):
        shutil.copyfile(BRAND / name, ASSETS / name)


if __name__ == "__main__":
    build_marks()
    build_wordmarks()
    build_card()
    build_x_profile()
    build_rasters()
    print("Brand assets rebuilt.")
