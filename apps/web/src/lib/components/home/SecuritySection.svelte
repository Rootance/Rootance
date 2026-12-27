<script lang="ts">
	import { docUrl } from '$lib/brand'
	import { Disclosure } from '$lib/components/ui'
	import ArrowUpRight from '$lib/components/ui/icons/ArrowUpRight.svelte'
	import { getI18n } from '$lib/i18n'
	import PqLockRatchet from './PqLockRatchet.svelte'
	import QuorumStrip from './QuorumStrip.svelte'
	import RevokeDrill from './RevokeDrill.svelte'

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const locale = $derived(i18n.locale)

	let auditOpen = $state(false)

	const capabilities = $derived([
		{ service: m.cap.x509, spec: m.cap.x509Val },
		{ service: m.cap.mtc, spec: m.cap.mtcVal },
		{ service: m.cap.tkd, spec: m.cap.tkdVal },
		{ service: m.cap.time, spec: m.cap.timeVal },
		{ service: m.cap.custody, spec: m.cap.custodyVal }
	])

	// Landmark-relative inclusion proofs: 32 B per sibling (docs/whitepaper.md, section 5.1).
	const smtBars = [
		{ x: 82, bytes: 300, scale: '256' },
		{ x: 162, bytes: 556, scale: '65K' },
		{ x: 242, bytes: 684, scale: '1M' },
		{ x: 322, bytes: 812, scale: '16.7M' }
	].map((bar) => ({ ...bar, h: Math.round(bar.bytes * 0.12) }))

	const params = $derived([
		{ num: '165-bit', gold: true, title: 'QUANTUM MLWE · FIPS 204', note: m.crypto.p1 },
		{ num: '43-of-64', gold: false, title: 'SIMPLEX BFT · 2.0s SLOTS', note: m.crypto.p2 },
		{ num: '9-of-13', gold: false, title: 'MODULE-MP12 · PQ-TKD', note: m.crypto.p3 },
		{ num: '132-bit', gold: false, title: 'KOALABEAR · LOGUP STARK', note: m.crypto.p4 }
	])

	const standards = [
		'NIST FIPS 204 (ML-DSA)',
		'NIST FIPS 203 (ML-KEM)',
		'IETF PLANTS MTC',
		'RFC 9881',
		'RFC 9052 / 9053 COSE',
		'RFC 8949 CBOR',
		'RFC 8555 ACME v2',
		'RFC 9773 ARI',
		'RFC 8659 CAA'
	] as const
</script>

<section
	id="security"
	tabindex="-1"
	aria-labelledby="security-title"
	class="border-t border-line rta-section"
>
	<div class="rta-container">
		<h2 id="security-title" class="mb-8 rta-h2">{m.safe.title}</h2>

		<QuorumStrip />

		<div
			class="mt-12 grid grid-cols-2 grid-rows-[auto_auto_1fr] gap-x-[clamp(28px,4vw,56px)] max-[48rem]:mt-10 max-[48rem]:grid-cols-1 max-[48rem]:grid-rows-none max-[48rem]:gap-y-9"
		>
			<article
				class="row-span-3 grid min-w-0 grid-rows-subgrid gap-y-0 max-[48rem]:row-span-1 max-[48rem]:block"
			>
				<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
					{m.safe.lock}
				</h3>
				<p class="mt-2.5 mb-5 text-silver">{m.safe.lockDesc}</p>
				<PqLockRatchet />
			</article>
			<article
				class="row-span-3 grid min-w-0 grid-rows-subgrid gap-y-0 max-[48rem]:row-span-1 max-[48rem]:block"
			>
				<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
					{m.safe.revoke}
				</h3>
				<p class="mt-2.5 mb-5 text-silver">{m.safe.revokeDesc}</p>
				<RevokeDrill />
			</article>
		</div>

		<div
			class="mt-12 grid grid-cols-[minmax(0,0.8fr)_minmax(0,1.4fr)] gap-[clamp(28px,6vw,90px)] max-[62rem]:grid-cols-1 max-[48rem]:mt-10"
		>
			<article>
				<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
					{m.safe.ledger}
				</h3>
				<p class="mt-2.5 mb-3 text-silver">{m.safe.ledgerDesc}</p>
				<a href={docUrl('blueprint', locale)} class="rta-link">
					<span>{m.foot.blueprint}</span>
					<ArrowUpRight class="rta-arrow-ne text-slate" />
				</a>
			</article>

			<div id="capabilities" class="min-w-0">
				<table class="w-full border-collapse text-[0.94rem] tabular-nums">
					<caption class="sr-only">{m.cap.caption}</caption>
					<thead class="max-[40rem]:sr-only">
						<tr class="border-b border-line-strong text-left text-[0.86rem] text-silver">
							<th scope="col" class="py-2 pr-5 font-semibold">{m.cap.service}</th>
							<th scope="col" class="py-2 font-semibold">{m.cap.spec}</th>
						</tr>
					</thead>
					<tbody>
						{#each capabilities as row (row.service)}
							<tr
								class="border-b border-line transition-colors hover:bg-titanium max-[40rem]:block max-[40rem]:py-2.5"
							>
								<th
									scope="row"
									class="py-2.5 pr-5 text-left align-top font-medium text-bone max-[40rem]:block max-[40rem]:py-0"
								>
									{row.service}
								</th>
								<td
									class="py-2.5 align-top font-mono text-[0.86rem] text-silver max-[40rem]:block max-[40rem]:py-1"
								>
									<!-- Break only between facts, never inside names such as ML-DSA-65. -->
									<span class="flex flex-wrap gap-x-5">
										{#each row.spec.split(' · ') as fact (fact)}
											<span class="whitespace-nowrap">{fact}</span>
										{/each}
									</span>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</div>

		<!-- Cryptography and proof audit drawer -->
		<Disclosure
			id="audit-drawer"
			bind:open={auditOpen}
			summary={m.crypto.auditSummary}
			class="mt-8 max-[48rem]:mt-6"
		>
			<div
				class="grid grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)] items-start gap-6 border-t border-line p-6 max-[960px]:grid-cols-1 max-[40rem]:px-0 max-[40rem]:py-3.5"
			>
				<!-- SMT Logarithmic Proof Scaling SVG Chart -->
				<div class="min-w-0">
					<h3 class="mb-2 text-base leading-[1.3] font-semibold text-bone">
						{m.crypto.smtTitle}
					</h3>
					<p class="mb-3.5 text-sm leading-[1.6] text-silver">{m.crypto.smtDesc}</p>

					{#key auditOpen}
						<svg
							viewBox="0 0 420 214"
							role="img"
							aria-label={m.a11y.smtChart}
							class="block w-full rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-2.5"
						>
							<g stroke="#272D38" stroke-width="1">
								<line x1="64" y1="28" x2="406" y2="28" stroke-dasharray="3 3" />
								<line x1="64" y1="68" x2="406" y2="68" stroke-dasharray="3 3" />
								<line x1="64" y1="108" x2="406" y2="108" stroke-dasharray="3 3" />
								<line x1="64" y1="148" x2="406" y2="148" />
							</g>
							<g
								fill="#8B93A3"
								font-family="ui-monospace, Menlo, monospace"
								font-size="13"
								text-anchor="end"
							>
								<text x="56" y="33">1000 B</text>
								<text x="56" y="73">667 B</text>
								<text x="56" y="113">333 B</text>
								<text x="56" y="153">0 B</text>
							</g>
							<g>
								{#each smtBars as bar, i (bar.scale)}
									<rect
										class={auditOpen ? 'rta-smt-bar' : undefined}
										style="--i: {i}"
										x={bar.x}
										y={148 - bar.h}
										width="52"
										height={bar.h}
										rx="1"
										fill="#D9A441"
									/>
									<text
										x={bar.x + 26}
										y={140 - bar.h}
										fill="#F0EFEA"
										font-family="ui-monospace, Menlo, monospace"
										font-size="13"
										text-anchor="middle"
									>
										~{bar.bytes} B
									</text>
									<text
										x={bar.x + 26}
										y="170"
										fill="#A4AAB6"
										font-family="ui-monospace, Menlo, monospace"
										font-size="13"
										text-anchor="middle"
									>
										{bar.scale}
									</text>
								{/each}
							</g>
							<text
								x="234"
								y="198"
								fill="#8B93A3"
								font-family="ui-monospace, Menlo, monospace"
								font-size="13"
								text-anchor="middle"
							>
								{m.crypto.smtAxis}
							</text>
						</svg>
					{/key}
				</div>

				<!-- Auditable Lattice Parameter Tiles -->
				<div class="min-w-0">
					<h3 class="mb-2 text-base leading-[1.3] font-semibold text-bone">
						{m.crypto.paramsTitle}
					</h3>
					<p class="mb-3.5 text-sm leading-[1.6] text-silver">{m.crypto.paramsDesc}</p>

					<div class="grid grid-cols-2 gap-3 max-[520px]:grid-cols-1">
						{#each params as tile (tile.title)}
							<div class="rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-[15px]">
								<div
									class="font-mono text-[1.3125rem] leading-[1.15] font-semibold {tile.gold
										? 'text-gold'
										: 'text-bone'}"
								>
									{tile.num}
								</div>
								<div class="mt-1.5 font-mono text-xs text-silver">{tile.title}</div>
								<div class="mt-1.5 text-[0.8125rem] leading-[1.48] text-slate">{tile.note}</div>
							</div>
						{/each}
					</div>
				</div>
			</div>

			<div
				class="mt-4.5 flex flex-wrap items-center justify-between gap-x-5 gap-y-2.5 border-t border-line pt-4 font-mono text-xs text-slate"
			>
				<span>{m.crypto.standards}</span>
				<ul class="m-0 flex list-none flex-wrap gap-x-4 gap-y-2 p-0 text-silver">
					{#each standards as std (std)}
						<li>{std}</li>
					{/each}
				</ul>
			</div>
		</Disclosure>
	</div>
</section>
