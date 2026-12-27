<script lang="ts">
	import { docUrl } from '$lib/brand'
	import { Disclosure } from '$lib/components/ui'
	import ArrowRight from '$lib/components/ui/icons/ArrowRight.svelte'
	import ArrowUpRight from '$lib/components/ui/icons/ArrowUpRight.svelte'
	import { getI18n } from '$lib/i18n'
	import { Accordion } from 'bits-ui'
	import PqLockRatchet from './PqLockRatchet.svelte'
	import RevokeDrill from './RevokeDrill.svelte'

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const locale = $derived(i18n.locale)

	let openPolicies = $state<string[]>([])
	let auditOpen = $state(false)

	const capabilities = $derived([
		{ service: m.cap.mtc, spec: m.cap.mtcVal },
		{ service: m.cap.x509, spec: m.cap.x509Val },
		{ service: m.cap.vetkd, spec: m.cap.vetkdVal },
		{ service: m.cap.time, spec: m.cap.timeVal },
		{ service: m.cap.custody, spec: m.cap.custodyVal }
	])

	const smtBars = [
		{
			x: 80,
			y: 129,
			h: 19,
			bytes: '158 B',
			scale: '2-3',
			fill: '#8B93A3',
			text: '#F0EFEA',
			label: '#A4AAB6',
			bold: false
		},
		{
			x: 146,
			y: 96,
			h: 52,
			bytes: '429 B',
			scale: '1K',
			fill: '#8B93A3',
			text: '#F0EFEA',
			label: '#A4AAB6',
			bold: false
		},
		{
			x: 212,
			y: 58,
			h: 90,
			bytes: '748 B',
			scale: '1M',
			fill: '#D9A441',
			text: '#D9A441',
			label: '#D9A441',
			bold: true
		},
		{
			x: 278,
			y: 46,
			h: 102,
			bytes: '854 B',
			scale: '10M',
			fill: '#F0EFEA',
			text: '#F0EFEA',
			label: '#A4AAB6',
			bold: false
		},
		{
			x: 344,
			y: 33,
			h: 115,
			bytes: '960 B',
			scale: '100M',
			fill: '#F0EFEA',
			text: '#F0EFEA',
			label: '#A4AAB6',
			bold: false
		}
	] as const

	const params = $derived([
		{ num: '165-bit', gold: true, title: 'QUANTUM MLWE · FIPS 204', note: m.crypto.p1 },
		{ num: '43-of-64', gold: false, title: 'SIMPLEX BFT · 2.0s SLOTS', note: m.crypto.p2 },
		{ num: '9-of-13', gold: false, title: 'MODULE-MP12 · PQ-vetKD', note: m.crypto.p3 },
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
	class="border-t border-line py-[clamp(52px,5.7vw,90px)] max-[48rem]:py-[42px]"
>
	<div class="rta-container">
		<h2 id="security-title" class="mb-8 text-[clamp(1.8rem,3vw,2.4rem)] leading-[1.22] text-bone">
			{m.safe.title}
		</h2>

		<div class="grid grid-cols-2 gap-[clamp(32px,6vw,90px)] max-[48rem]:grid-cols-1">
			<!-- Interactive security policies -->
			<Accordion.Root type="multiple" bind:value={openPolicies} class="min-w-0">
				<Accordion.Item
					value="lock"
					class="min-w-0 border-t border-line-strong data-[state=open]:pb-[1.1rem]"
				>
					<Accordion.Header level={3}>
						<Accordion.Trigger
							class="group flex min-h-[46px] w-full items-center gap-3 py-4 text-left font-[550] text-bone"
						>
							<span
								aria-hidden="true"
								class="ml-0.5 inline-block size-[0.42em] flex-none -rotate-45 border-r-[1.5px] border-b-[1.5px] border-current transition-transform duration-150 group-data-[state=open]:-translate-y-0.5 group-data-[state=open]:rotate-45"
							></span>
							<span>{m.safe.lock}</span>
						</Accordion.Trigger>
					</Accordion.Header>
					<Accordion.Content hiddenUntilFound class="min-w-0">
						<p class="mb-4 max-w-[80ch] text-silver">{m.safe.lockDesc}</p>
						<PqLockRatchet />
					</Accordion.Content>
				</Accordion.Item>

				<Accordion.Item
					value="revoke"
					class="min-w-0 border-t border-line-strong data-[state=open]:pb-[1.1rem]"
				>
					<Accordion.Header level={3}>
						<Accordion.Trigger
							class="group flex min-h-[46px] w-full items-center gap-3 py-4 text-left font-[550] text-bone"
						>
							<span
								aria-hidden="true"
								class="ml-0.5 inline-block size-[0.42em] flex-none -rotate-45 border-r-[1.5px] border-b-[1.5px] border-current transition-transform duration-150 group-data-[state=open]:-translate-y-0.5 group-data-[state=open]:rotate-45"
							></span>
							<span>{m.safe.revoke}</span>
						</Accordion.Trigger>
					</Accordion.Header>
					<Accordion.Content hiddenUntilFound class="min-w-0">
						<p class="mb-4 max-w-[80ch] text-silver">{m.safe.revokeDesc}</p>
						<RevokeDrill />
					</Accordion.Content>
				</Accordion.Item>

				<Accordion.Item
					value="ledger"
					class="min-w-0 border-y border-line-strong data-[state=open]:pb-[1.1rem]"
				>
					<Accordion.Header level={3}>
						<Accordion.Trigger
							class="group flex min-h-[46px] w-full items-center gap-3 py-4 text-left font-[550] text-bone"
						>
							<span
								aria-hidden="true"
								class="ml-0.5 inline-block size-[0.42em] flex-none -rotate-45 border-r-[1.5px] border-b-[1.5px] border-current transition-transform duration-150 group-data-[state=open]:-translate-y-0.5 group-data-[state=open]:rotate-45"
							></span>
							<span>{m.safe.ledger}</span>
						</Accordion.Trigger>
					</Accordion.Header>
					<Accordion.Content hiddenUntilFound class="min-w-0">
						<p class="mb-4 max-w-[80ch] text-silver">{m.safe.ledgerDesc}</p>
						<a
							href={docUrl('blueprint', locale)}
							class="inline-flex items-center gap-1.5 py-[5px] text-[0.93rem] font-[550] text-bone no-underline hover:underline hover:underline-offset-4"
						>
							<span>{m.foot.blueprint}</span>
							<ArrowUpRight class="text-slate" />
						</a>
					</Accordion.Content>
				</Accordion.Item>
			</Accordion.Root>

			<!-- Capabilities summary table -->
			<div id="capabilities" class="min-w-0">
				<table class="w-full border-collapse text-[0.94rem] tabular-nums">
					<caption class="sr-only">{m.cap.caption}</caption>
					<thead>
						<tr>
							<th
								scope="col"
								class="border-b border-line py-2 text-left text-[0.86rem] font-semibold text-silver"
							>
								{m.cap.service}
							</th>
							<th
								scope="col"
								class="border-b border-line py-2 pl-3 text-right font-mono text-[0.86rem] font-semibold text-silver"
							>
								{m.cap.spec}
							</th>
						</tr>
					</thead>
					<tbody>
						{#each capabilities as row (row.service)}
							<tr>
								<th scope="row" class="border-b border-line py-2 text-left font-normal text-bone">
									{row.service}
								</th>
								<td class="border-b border-line py-2 pl-3 text-right font-mono text-silver">
									{row.spec}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>

				<a
					href="/caa"
					class="mt-4 inline-flex items-center gap-1.5 py-[5px] text-[0.93rem] font-[550] text-bone no-underline hover:underline hover:underline-offset-4"
				>
					<span>{m.tool.caa}</span>
					<ArrowRight class="size-3.5 text-slate" />
				</a>
			</div>
		</div>

		<!-- Cryptography and proof audit drawer -->
		<Disclosure
			id="audit-drawer"
			bind:open={auditOpen}
			summary={m.crypto.auditSummary}
			class="mt-6 max-[48rem]:mt-4"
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
										y={bar.y}
										width="44"
										height={bar.h}
										rx="1"
										fill={bar.fill}
									/>
									<text
										x={bar.x + 22}
										y={bar.y - 8}
										fill={bar.text}
										font-family="ui-monospace, Menlo, monospace"
										font-size="13"
										font-weight={bar.bold ? '700' : undefined}
										text-anchor="middle"
									>
										{bar.bytes}
									</text>
									<text
										x={bar.x + 22}
										y="170"
										fill={bar.label}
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
