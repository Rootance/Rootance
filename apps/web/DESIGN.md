# Rootance Web Design System (`apps/web/DESIGN.md`)

Design rules and UI conventions for `@rootance/web` (`https://rootance.org`). Brand geometry and canonical asset tokens live in [`../../brand/README.md`](../../brand/README.md) and [`../../brand/tokens.json`](../../brand/tokens.json); CSS `@theme` tokens live in [`src/app.css`](src/app.css).

## 1. Visual Direction

- **Theme**: **HSM Monolith × Quorum `R`** (`NO BLUR · NO FLOAT · DISCRETE GRID`).
- **Surfaces & Accents**: Dark basalt primary surface (`#0B0D10`), deep code wells (`#07090B`), titanium cards (`#14181F`), `1px` hairline borders (`#272D38` / `#3A4252`), bone primary ink (`#F0EFEA`), silver secondary ink (`#A4AAB6`), slate metadata ink (`#8B93A3`), single brand accent gold (`#D9A441`), and coral alert (`#E05A47` / `#F28B7C`).
- **Geometry**: Sharp `2px` control radius (`--radius-rta: 2px`). Avoid neon glow, soft shadows, glass blur, or gradient fills.
- **Motion**: Progressive enhancement gated on `html[data-motion='on']` (respects `prefers-reduced-motion` and the header `MotionToggle`). Content must always rest cleanly in its final state when motion is off.

## 2. Typography & Font-Size Rules

### Hard Rules

1. **Minimum font size is `12px` (`text-xs` / `0.75rem`)**: Never render text smaller than `12px` anywhere in the application, including metadata labels, footnotes, table captions, badges, and scaled SVG charts.
2. **Strictly follow the Tailwind CSS v4 `font-size` scale**: Use only Tailwind's built-in font-size utilities (`text-xs` through `text-9xl`) in `.svelte` templates, and Tailwind's corresponding `--text-*` / `--text-*--line-height` CSS variables in `src/app.css`.
3. **No arbitrary font sizes**: Do **not** use arbitrary `text-[...]` font-size values (such as `text-[0.72rem]`, `text-[0.8125rem]`, `text-[11px]`, or `text-[clamp(...)]`), `text-(length:...)`, or raw CSS `font-size` magic numbers. Use responsive Tailwind utilities (`text-3xl md:text-4xl`, `text-3xl min-[24rem]:text-4xl lg:text-5xl xl:text-6xl`) instead of `clamp()`.
4. **Prevent mobile input zoom**: Text `<input>` elements use `text-sm max-sm:text-base` (`14px` desktop, `16px` mobile) so mobile browsers do not auto-zoom on focus.
5. **Scaled SVG legibility**: Inline `<svg>` diagrams with a `viewBox` must choose `font-size` and `viewBox` width so labels remain `>= 12px` even on narrow (`~360px`) viewports (for example, `font-size="14"` inside `viewBox="0 0 380 216"`).
6. **Root font size**: Never override `html { font-size }`; keep the browser default (`1rem = 16px`) so user accessibility font preferences work as expected.

### Tailwind CSS v4 Font-Size Scale

| Utility     | CSS Variable  | Size (`rem` / `px`) | Default Line Height (`--text-*--line-height`) | Usage in `apps/web`                                                                                                                                                                                 |
| :---------- | :------------ | :------------------ | :-------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `text-xs`   | `--text-xs`   | `0.75rem` (`12px`)  | `calc(1 / 0.75)` (`1.333`)                    | **Hard minimum floor.** Badges, eyebrows, KPI labels/captions, form hints/errors, dense log tables, compact copy buttons, PEM textareas. Never for multi-sentence body prose.                       |
| `text-sm`   | `--text-sm`   | `0.875rem` (`14px`) | `calc(1.25 / 0.875)` (`1.429`)                | Navigation links, `sm`/`md` buttons, `ToggleGroup`, `Checkbox`, `Input` (desktop), `rta-link`, code blocks (`<pre>`), footer links & descriptions, table cells, interactive demos, caveats/banners. |
| `text-base` | `--text-base` | `1rem` (`16px`)     | `calc(1.5 / 1)` (`1.5`)                       | Default body copy, section & tab leads, `lg` buttons, `Disclosure` & accordion triggers, modal/card `h3` headings, mobile `<input>` (`max-sm:text-base`).                                           |
| `text-lg`   | `--text-lg`   | `1.125rem` (`18px`) | `calc(1.75 / 1.125)` (`1.556`)                | Hero subheadline on desktop (`text-lg max-[48rem]:text-base`), mobile subsection `h3`, compact widget titles (`HandshakeRace`, `QuorumStrip`), telemetry KPI values.                                |
| `text-xl`   | `--text-xl`   | `1.25rem` (`20px`)  | `calc(1.75 / 1.25)` (`1.4`)                   | Desktop column `h3` headings (`text-xl max-[48rem]:text-lg`), sandbox tab `h2` on mobile (`text-xl md:text-2xl`), parameter tile figures (`165-bit`, `43-of-64`).                                   |
| `text-2xl`  | `--text-2xl`  | `1.5rem` (`24px`)   | `calc(2 / 1.5)` (`1.333`)                     | Track card headings (`ScenariosSection`), sandbox tab & runbook `h2` on desktop (`md:text-2xl`), quorum threshold headline numbers (`QuorumStrip`).                                                 |
| `text-3xl`  | `--text-3xl`  | `1.875rem` (`30px`) | `calc(2.25 / 1.875)` (`1.2`)                  | Section `h2` (`rta-h2`) and sub-page `h1` (`/caa`, `/sandbox/mtc`, error page) on mobile (`< 48rem`), Hero `h1` on tiny screens (`< 24rem`).                                                        |
| `text-4xl`  | `--text-4xl`  | `2.25rem` (`36px`)  | `calc(2.5 / 2.25)` (`1.111`)                  | Section `h2` (`rta-h2`) and sub-page `h1` on desktop (`>= 48rem`), Hero `h1` on standard mobile/tablet (`min-[24rem]:text-4xl`).                                                                    |
| `text-5xl`  | `--text-5xl`  | `3rem` (`48px`)     | `1`                                           | Hero `h1` on `lg` desktop (`1024px–1279px`).                                                                                                                                                        |
| `text-6xl`  | `--text-6xl`  | `3.75rem` (`60px`)  | `1`                                           | Hero `h1` on `xl` desktop (`>= 1280px`).                                                                                                                                                            |
| `text-7xl`  | `--text-7xl`  | `4.5rem` (`72px`)   | `1`                                           | Reserved for future oversized display numerals.                                                                                                                                                     |
| `text-8xl`  | `--text-8xl`  | `6rem` (`96px`)     | `1`                                           | Reserved.                                                                                                                                                                                           |
| `text-9xl`  | `--text-9xl`  | `8rem` (`128px`)    | `1`                                           | Reserved.                                                                                                                                                                                           |

### Font Families & Bilingual Notes

- **Display (`--font-display`)**: `Space Grotesk` (Latin `unicode-range` subset shipped in `static/assets/fonts/space-grotesk-latin.woff2`) with system sans/CJK fallback (`PingFang SC`, `Hiragino Sans GB`, `Noto Sans CJK SC`, `Microsoft YaHei`). Applied to `h1`–`h4`.
- **Body (`--font-sans`)**: Platform system sans + CJK stack; base `line-height: 1.6` on `html`.
- **Mono (`--font-mono`)**: Platform monospace stack with `font-variant-numeric: tabular-nums slashed-zero` on `.font-mono`.
- **CJK Line-Height**: When using `text-4xl`–`text-6xl` on multi-line Chinese headings, apply explicit leading (`leading-tight` or `leading-[1.18]`) so Chinese glyphs never collide vertically.

## 3. Enforcement

Automated unit test [`src/lib/typography.test.ts`](src/lib/typography.test.ts) runs as part of `pnpm --filter @rootance/web test` and fails if:

- Any `.svelte` file contains an arbitrary font-size utility (`text-[...]` with CSS length/function units or `text-(length:...)`).
- `src/app.css` contains any `font-size` declaration outside Tailwind's `--text-xs` .. `--text-9xl` variables.
- Any inline `<svg>` `font-size` attribute is `< 12` or scales below `12px` at a `340px` mobile container width.
