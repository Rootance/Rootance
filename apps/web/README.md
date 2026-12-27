# Rootance Web (`apps/web/`)

Bilingual (**English / 简体中文**) SvelteKit web application for `https://rootance.org`, built with **Svelte 5 (runes)**, **Tailwind CSS v4**, and **bits-ui**, deployed on **Cloudflare Pages** (`@sveltejs/adapter-cloudflare`). Implements the **HSM Monolith × Quorum `Q`** brand identity (`../../brand/`).

## Layout

```text
apps/web/
├── package.json              # Workspace scripts (`@rootance/web`)
├── svelte.config.js          # Svelte 5 runes mode, Cloudflare adapter & CSP
├── vite.config.ts            # Vite + @tailwindcss/vite + Vitest
├── tsconfig.json             # Strict TypeScript config extending SvelteKit
├── eslint.config.js          # ESLint + typescript-eslint + eslint-plugin-svelte
├── wrangler.jsonc            # Cloudflare Pages config (`.svelte-kit/cloudflare`)
├── _headers                  # Cache & security headers merged by Cloudflare adapter
├── static/                   # Copied verbatim into Cloudflare Pages output
│   ├── llms.txt              # English summary
│   ├── llms-zh.txt           # Simplified Chinese summary
│   └── assets/               # Favicons, logo, social card and illustrations
└── src/
    ├── app.html              # SSR `%lang%` shell & pre-paint motion bootstrap
    ├── app.css               # Tailwind v4 `@theme` Basalt/Gold tokens & keyframes
    ├── hooks.server.ts       # Locale resolution (`?lang=` / cookie / Accept-Language) & headers
    ├── routes/
    │   ├── +layout.server.ts # Passes SSR-resolved locale
    │   ├── +layout.svelte    # Request-scoped `I18n` & `MotionState` contexts + `NavProgress`
    │   ├── +error.svelte     # Bilingual error / 404 boundary
    │   ├── +page.svelte      # Homepage (Hero, Strengths, Scenarios, Quickstart, Security, Roadmap)
    │   └── caa/+page.svelte  # Local DNS `CAA` record generator (`/caa` and `/caa/`)
    └── lib/
        ├── brand.ts          # Canonical URLs & localized repository doc link resolver
        ├── utils.ts          # `cn()` (`clsx` + `tailwind-merge`) & component ref types
        ├── i18n/             # Typed EN / zh-CN catalogs, context & `LocaleSwitcher`
        ├── motion/           # WCAG 2.2.2 `MotionState` & `MotionToggle`
        ├── caa/              # Pure DNS validation & RFC 8659 CAA formatting + unit tests
        ├── lattice/          # Quorum `Q` state math, Living Lattice canvas renderer & Web Worker
        └── components/
            ├── ui/           # Reusable `bits-ui` + Tailwind primitives (Button, Checkbox, Disclosure, DropdownMenu, Modal, Tabs, ToggleGroup, Input, Card, Badge, CopyButton)
            ├── layout/       # `BrandMark`, `NavProgress`, `SiteHeader`, `SiteFooter`
            ├── home/         # Homepage sections & interactive simulations
            └── tools/        # `CaaGenerator` (extensible for future web tools)
```

## Features

- **Interactive 11-of-16 Quorum `Q` & Living Lattice**: Roving-tabindex 4 × 4 signer grid paired with an `OffscreenCanvas` Web Worker (with automatic main-thread fallback). Hovering empty hero space reveals a miniature `Q`; clicking sends a gold ripple. Motion automatically halts below quorum, outside the viewport, in background tabs, or when paused via the header motion toggle.
- **Handshake Payload Race**: Compares a traditional post-quantum X.509 chain (~20 KB / 14 TCP packets, stalling at TCP `IW10`) against a Rootance MTC inclusion proof (`429 B` / `748 B` / `960 B`, 1 packet) across `1K`, `1M`, and `100M` scales.
- **Interactive Security Drills & Audit Drawer**: `pq_lock` one-way downgrade ratchet demo, 3-step priority emergency revocation drill, logarithmic Merkle proof scaling chart (`158 B → 960 B`), and lattice parameter tiles.
- **Local DNS `CAA` Generator (`/caa`)**: Validates domains and formats `issue` / `issuewild` records strictly in the browser without sending input to any server.
- **SSR Bilingual Support (`?lang=en` / `?lang=zh`)**: Resolves language on the server from `?lang=`, `rta_locale` cookie, or `Accept-Language`, and keeps runtime language switches synced across routes.

## Develop & Verify

Run from the repository root (`rootance/`) or inside `apps/web/`:

```bash
pnpm install

# Local Vite dev server (http://localhost:5173)
pnpm --filter @rootance/web dev

# Type & Svelte checks, Prettier + ESLint, unit tests, production build
pnpm --filter @rootance/web check
pnpm --filter @rootance/web lint
pnpm --filter @rootance/web test
pnpm --filter @rootance/web build

# Local Cloudflare Pages preview (runs built _worker.js + _headers)
pnpm --filter @rootance/web preview
```

## Deploy to Cloudflare Pages (`rootance.org`)

### Option 1: Git Integration (Recommended)

1. In **Cloudflare Dashboard → Workers & Pages → Create → Pages → Connect to Git**, select `Rootance/rootance`.
2. Configure:
   - **Project name**: `rootance-web` (matches `wrangler.jsonc`)
   - **Production branch**: `main`
   - **Root directory**: `apps/web`
   - **Build command**: `pnpm install --frozen-lockfile && pnpm run build`
   - **Build output directory**: `.svelte-kit/cloudflare`
3. Deploy.

### Option 2: Direct Upload via Wrangler CLI

```bash
pnpm install
pnpm --filter @rootance/web exec wrangler login
pnpm --filter @rootance/web deploy
```

> **DNS `CAA` note for Universal SSL**: Do not publish _only_ `0 issue "rootance.org"` on the live `rootance.org` zone until Track A is trusted by public browsers. While Cloudflare Universal SSL serves the site, allow Cloudflare's issuing CAs (e.g. `pki.goog` / `letsencrypt.org`) or let Cloudflare manage automatic `CAA` records when binding the domain.
