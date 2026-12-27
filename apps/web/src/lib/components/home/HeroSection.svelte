<script lang="ts">
	import { Button } from '$lib/components/ui'
	import ArrowRight from '$lib/components/ui/icons/ArrowRight.svelte'
	import { getI18n } from '$lib/i18n'
	import {
		CANONICAL_QUORUM,
		isQuorumValid,
		stepQuorumFaultOrReset,
		toggleQuorumShare,
		type ShareKind
	} from '$lib/lattice/quorum'
	import { cn } from '$lib/utils'
	import LivingLattice from './LivingLattice.svelte'
	import QuorumPlate from './QuorumPlate.svelte'

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const locale = $derived(i18n.locale)

	let quorumState = $state<ShareKind[]>([...CANONICAL_QUORUM])
	const valid = $derived(isQuorumValid(quorumState))

	let heroEl = $state<HTMLElement | null>(null)
	let copyEl = $state<HTMLDivElement | null>(null)
	let stageEl = $state<HTMLElement | null>(null)
	let gridEl = $state<HTMLElement | null>(null)
	let controlsEl = $state<HTMLElement | null>(null)
	let plateRef = $state<QuorumPlate | null>(null)
</script>

<section
	bind:this={heroEl}
	id="top"
	aria-labelledby="hero-title"
	class="relative isolate overflow-x-clip"
>
	<LivingLattice
		{heroEl}
		{stageEl}
		{copyEl}
		{gridEl}
		{controlsEl}
		{quorumState}
		{valid}
		onImpact={(msg) => plateRef?.triggerImpact(msg.type, msg.index)}
	/>

	<div
		class="rta-container grid grid-cols-[minmax(0,1.32fr)_minmax(0,1fr)] items-center gap-10 py-[clamp(56px,6.8vw,110px)] max-[62rem]:gap-6 max-[48rem]:grid-cols-1 max-[48rem]:gap-5 max-[48rem]:pt-11 max-[48rem]:pb-[34px]"
	>
		<div bind:this={copyEl} class="rta-hero-copy min-w-0">
			<p
				class="mb-6 flex items-center gap-2.5 font-mono text-[0.825rem] text-silver max-[48rem]:mb-4 max-[48rem]:text-xs"
			>
				<span class="size-[7px] flex-none bg-gold" aria-hidden="true"></span>
				{m.hero.stage}
			</p>

			<h1
				id="hero-title"
				class={cn(
					'text-bone',
					locale === 'zh'
						? 'text-[clamp(2.5rem,4.6vw,4rem)] leading-[1.18] tracking-[-0.035em]'
						: 'text-[clamp(2.5rem,4.5vw,4rem)] leading-[1.06] tracking-[-0.04em]',
					'max-[48rem]:text-[clamp(1.95rem,8.52vw,2.95rem)]'
				)}
			>
				<span class="block">{m.hero.line1}</span>
				<span class="block">{m.hero.line2}</span>
			</h1>

			<p
				class="mt-6 mb-8 max-w-[52ch] text-[clamp(1.05rem,1.32vw,1.17rem)] leading-[1.72] text-silver max-[48rem]:mt-4 max-[48rem]:mb-5.5 max-[48rem]:text-base"
			>
				{m.hero.sub}
			</p>

			<div class="flex flex-wrap items-center gap-3.5 max-[48rem]:gap-3">
				<Button
					href="/sandbox/mtc?tab=verifier"
					variant="gold"
					size="lg"
					class="group no-underline hover:no-underline max-[48rem]:px-3.5 max-[48rem]:text-[0.88rem]"
				>
					<span>{m.hero.verify}</span>
					<ArrowRight
						class="size-4 transition-transform duration-200 ease-[var(--ease-detent)] group-hover:translate-x-1 max-[23rem]:hidden"
					/>
				</Button>
				<Button
					href="#quickstart"
					variant="outline"
					size="lg"
					class="no-underline hover:no-underline max-[48rem]:px-3.5 max-[48rem]:text-[0.88rem]"
				>
					{m.hero.run}
				</Button>
			</div>
		</div>

		<QuorumPlate
			bind:this={plateRef}
			bind:stageEl
			bind:gridEl
			bind:controlsEl
			{quorumState}
			{valid}
			onToggle={(i) => (quorumState = toggleQuorumShare(quorumState, i))}
			onStepFaultOrReset={() => (quorumState = stepQuorumFaultOrReset(quorumState))}
		/>
	</div>
</section>
