# Rootance Brand Assets

Visual direction: **HSM Monolith** (`NO BLUR · NO FLOAT · DISCRETE GRID`)  
Primary mark: **Quorum R** (`11-of-16` threshold `ML-DSA` genesis root lattice)

## Geometry & Meaning

The mark is an `R` on an exact `4 × 4` integer lattice (`16` nodes inside a `64 × 64` viewBox, `11×11` cells, `4`-unit gutters, `4`-unit outer margin):

```text
■ ■ ■ ■   row 0: 4 active
■ □ □ ■   row 1: 2 active, 2 hollow
■ ■ ◆ □   row 2: 3 active (1 gold), 1 hollow
■ □ □ ◆   row 3: 2 active (1 gold), 2 hollow
```

- **11 active shares** (`9` Bone Silver + `2` Gold Pin) map directly to the genesis **`11-of-16`** threshold `ML-DSA` (`ML-DSA-65`) root (`Rootance Root G1`).
- **5 hollow slots** map to Byzantine fault tolerance **`f = 5`**.
- The two gold shares and the bar joining them form the **leg of the `R`**, which is also its root.

## Two Sizes of the Same Mark

| Mark | Use at | Why |
| :--- | :--- | :--- |
| **Lattice** (`logo-mark*.svg`) | `48 px` and above | Shows all 16 shares |
| **Compact** (`logo-compact*.svg`) | Below `48 px`, and in icons | Same lattice without gaps or hollow slots, so it stays legible. `12`-unit grid, `3` units per cell |

The compact mark is pixel-aligned at multiples of `12 px`. The favicon plate adds a `2`-unit margin, so it is aligned at `16`, `32` and `48 px`.

## Color Palette

| Token | Hex | Role | Contrast vs `#0B0D10` |
| :--- | :--- | :--- | :---: |
| `basalt` | `#0B0D10` | Primary dark surface (anodized HSM body) | — |
| `basaltDeep` | `#07090B` | Terminal / code wells | — |
| `titanium` | `#14181F` | Machined card / panel surface | — |
| `border` | `#272D38` | 1 px hairline structural rule | — |
| `bone` | `#F0EFEA` | Primary text & active ring shares | `16.9:1` |
| `silver` | `#A4AAB6` | Secondary body copy | `8.3:1` |
| `slate` | `#8B93A3` | Muted metadata & coordinates | `6.3:1` |
| `goldPin` | `#D9A441` | Single brand accent (contact pins, CTAs, leg of the `R`) | `8.7:1` |
| `coralSignal` | `#E05A47` | Semantic alert only (revocation, unmet quorum, 2027 deadline) | `5.3:1` |

For light paper/documentation surfaces (`logo-mark-light.svg`, `wordmark-light.svg`), ink shifts to `#0E1116` and Gold Pin deepens to `#B58222` (`#946714` for small uppercase text, WCAG AA `5.0:1` on white).

## Asset Inventory

| File | Format / Size | Usage |
| :--- | :--- | :--- |
| `logo-mark.svg` | SVG (`64×64` viewBox) | Lattice mark on dark backgrounds |
| `logo-mark-light.svg` | SVG (`64×64` viewBox) | Lattice mark on light backgrounds |
| `logo-mark-mono.svg` | SVG (`currentColor`) | Single-color engraving, print, stamps |
| `logo-mark-1024.png` | PNG (`1024×1024`) | High-resolution transparent raster mark |
| `logo-compact.svg` / `logo-compact-light.svg` / `logo-compact-mono.svg` | SVG (`12×12` viewBox) | Compact mark for small sizes |
| `wordmark-dark.svg` / `wordmark-light.svg` | SVG (`78` units high) | Horizontal lockup, outlined text |
| `favicon.svg` | SVG (`16×16` viewBox) | Compact mark on a basalt plate for modern browsers |
| `favicon.ico` | ICO (`16, 32, 48`) | Legacy multi-resolution favicon |
| `favicon-16x16.png` / `favicon-32x32.png` | PNG | Browser tab icons |
| `app-icon.svg` / `apple-touch-icon.png` | SVG / PNG (`180×180`) | Full-bleed iOS / iPadOS home-screen icon |
| `avatar-github.svg` / `github-avatar.png` | SVG / PNG (`512×512`) | Square & circular-crop-safe GitHub / social avatar |
| `avatar-x.svg` / `x-avatar.png` | SVG / PNG (`400×400`) | Lattice avatar for X, which shows it large next to the header |
| `x-banner.svg` / `x-banner.png` | SVG / PNG (`1500×600`) | X profile header, composed around the avatar |
| `og-card.svg` / `og-card.png` | SVG / PNG (`1200×630`) | OpenGraph & Twitter link preview card |
| `banner-ascii.txt` | UTF-8 text | Unicode & 7-bit ASCII terminal banners (`rta-cli`) |
| `tokens.json` | JSON | Canonical color, radius, typography & lattice matrix tokens |

## X Profile

`x-avatar.png` and `x-banner.png` are a pair. Sixteen traces leave from behind the avatar and end in 11 active and 5 hollow nodes, so the header does not repeat the `R`.

- X asks for a `1500×500` header but also shows it at `2.5:1`. The canvas is `1500×600`, with all content inside `y = 50…550`, so either ratio crops only background.
- The avatar covers the lower left corner, up to about `x = 385` and `y = 380`. Keep text out of it.
- When uploading, center the crop vertically and do not zoom in.

## Typography

- **Display**: Space Grotesk (`OFL-1.1`) for the wordmark, headings and social card. The font ships in `apps/web/static/assets/fonts/`.
- **Body**: the platform system font. Chinese text uses the system CJK font throughout.
- **Mono**: the platform monospace stack in `tokens.json`.
- Set `Rootance` in a single weight and color. Do not split it into `Root` and `ance`.

## Rebuilding

Every SVG, PNG and ICO here comes from one script, which also copies the website's assets into `apps/web/`. Edit the script, not the output:

```bash
python3 -B brand/build.py
```

It needs `hb-view` with FreeType support (HarfBuzz), `rsvg-convert` (librsvg) and `magick` (ImageMagick). `tokens.json` and `banner-ascii.txt` are maintained by hand.

## Usage Rules

- Keep clear space around `logo-mark` equal to at least **1 lattice cell width** (`11/64` of the mark width).
- Use **`2px` sharp radius** across UI controls to stay faithful to the hardware aesthetic.
- **Do not** add neon glow, purple/cyan gradients, drop shadows, blur, or tilt/skew the `4×4` lattice.
- **Do not** alter the `11` active / `5` hollow count; it is a protocol constant, not arbitrary decoration.
