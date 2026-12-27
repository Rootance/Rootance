# Rootance Applications (`apps/`)

This directory hosts first-party web, end-user, and operator applications built on top of the Rootance HTTP / CBOR / `COSE_Sign1` APIs (`docs/api-reference.md`) and SDKs (`sdks/`):

- [`apps/web/`](web/README.md) — Official bilingual SvelteKit website (`rootance.org`, Tailwind CSS + `bits-ui` on Cloudflare Pages) featuring interactive lattice cryptography demos, handshake simulator, priority revocation drill, and DNS `CAA` record generator.
- `apps/operator/` *(planned)* — Mobile / PWA **Validator & Signer Operator App** for monitoring node & committee health (`GET /chain/status`, `GET /pki/root.pem`, `GET /metrics`) and submitting Passkey-signed governance votes without SSH access to node hosts.
- `apps/explorer/` *(planned)* — Public Simplex BFT block, L1 Merkle Tree Block (`MTB`), and dual-track `C2SP mtc-tlog` transparency explorer.
- `apps/wallet/` *(planned)* — Passkey-native `AccountId`, `pq_lock`, and social-recovery guardian management app (`rta-cli` companion).
