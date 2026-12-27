<script lang="ts">
	import { Button, ToggleGroup } from '$lib/components/ui'
	import { getI18n } from '$lib/i18n'
	import { getMotion, inView } from '$lib/motion'
	import { cn } from '$lib/utils'
	import { onDestroy } from 'svelte'

	type ScaleKey = '65k' | '1m' | '16m'
	type RacePhase = 'idle' | 'rta-done' | 'stalled' | 'done'

	const PACKET_SLOTS = 20
	const PACKET_BYTES = 1460
	const LEGACY_BYTES = 20_000
	const LEGACY_PACKETS = 14
	const RTA_PACKETS = 2

	// A landmark certificate is ~1,697 B without its proof (measured on the bundled ML-DSA-44
	// samples) plus the proof sizes in docs/whitepaper.md, section 5.1.
	const CERT_BASE_BYTES = 1_697
	const PROOF_BYTES: Record<ScaleKey, number> = { '65k': 556, '1m': 684, '16m': 812 }

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const motion = getMotion()

	let scale = $state<ScaleKey>('1m')
	let phase = $state<RacePhase>('idle')
	let legacyFilled = $state(LEGACY_PACKETS)
	let rtaFilled = $state(RTA_PACKETS)
	let animatingLegacyIdx = $state<number | null>(null)
	let animatingRta = $state(false)
	let showAck = $state(false)
	let srAnnouncement = $state('')
	let srToggle = false
	let timers: Array<ReturnType<typeof setTimeout>> = []

	const proofBytes = $derived(PROOF_BYTES[scale])
	const certBytes = $derived(CERT_BASE_BYTES + proofBytes)
	const certLabel = $derived((Math.round(certBytes / 10) * 10).toLocaleString('en-US'))
	const reductionPct = $derived(Math.floor((1 - certBytes / LEGACY_BYTES) * 100))
	const lastPacketPct = $derived(Math.round(((certBytes - PACKET_BYTES) / PACKET_BYTES) * 100))

	const scaleItems = $derived([
		{ value: '65k' as const, label: m.race.scale65k },
		{ value: '1m' as const, label: m.race.scale1m },
		{ value: '16m' as const, label: m.race.scale16m }
	])

	const legacyStateLabel = $derived(
		phase === 'stalled' ? m.race.stalled : phase === 'done' ? m.race.legacyDone : m.race.ready
	)

	const rtaStateLabel = $derived(phase === 'idle' ? m.race.ready : m.race.mtcDone)

	function clearTimers() {
		for (const id of timers) clearTimeout(id)
		timers = []
		showAck = false
		animatingLegacyIdx = null
		animatingRta = false
	}

	function announceDone() {
		srToggle = !srToggle
		const base = m.race.srDone(certLabel)
		srAnnouncement = srToggle ? base : `${base}\u00A0`
	}

	/** The scroll-triggered first run passes `announce = false`: only a user's action speaks. */
	function play(announce = true) {
		clearTimers()

		if (!motion.enabled) {
			legacyFilled = LEGACY_PACKETS
			rtaFilled = RTA_PACKETS
			phase = 'done'
			if (announce) announceDone()
			return
		}

		legacyFilled = 0
		rtaFilled = 0
		phase = 'idle'

		timers.push(
			setTimeout(() => {
				rtaFilled = 1
				animatingRta = true
			}, 95)
		)
		timers.push(
			setTimeout(() => {
				rtaFilled = RTA_PACKETS
				if (phase === 'idle') phase = 'rta-done'
			}, 150)
		)
		timers.push(
			setTimeout(() => {
				animatingRta = false
			}, 340)
		)

		for (let i = 0; i < LEGACY_PACKETS; i += 1) {
			const stallOffset = i >= 10 ? 480 : 0
			const delay = 80 + i * 55 + stallOffset
			timers.push(
				setTimeout(() => {
					legacyFilled = i + 1
					animatingLegacyIdx = i
					timers.push(
						setTimeout(() => {
							if (animatingLegacyIdx === i) animatingLegacyIdx = null
						}, 180)
					)
					if (i === 9) {
						phase = 'stalled'
						showAck = true
						timers.push(
							setTimeout(() => {
								showAck = false
							}, 500)
						)
					}
					if (i === LEGACY_PACKETS - 1) {
						phase = 'done'
						if (announce) announceDone()
					}
				}, delay)
			)
		}
	}

	function onScaleChange(next: ScaleKey) {
		scale = next
		play()
	}

	function playOnce() {
		if (motion.enabled && phase === 'idle') play(false)
	}

	onDestroy(clearTimers)
</script>

<div
	{@attach inView(playOnce, 45)}
	class="overflow-hidden rounded-[var(--radius-rta)] border border-t-2 border-line border-t-gold bg-titanium"
>
	<div
		class="flex flex-wrap items-center justify-between gap-3.5 border-b border-line bg-basalt-deep px-[22px] py-[18px] max-[40rem]:grid max-[40rem]:grid-cols-1 max-[40rem]:p-3.5"
	>
		<div class="min-w-0">
			<h3 class="text-[1.125rem] font-semibold text-bone">{m.race.title}</h3>
			<p class="mt-1 max-w-[78ch] text-sm text-silver">{m.race.sub}</p>
		</div>

		<div class="flex min-w-0 flex-wrap items-center gap-2">
			<ToggleGroup
				items={scaleItems}
				value={scale}
				onValueChange={onScaleChange}
				ariaLabel={m.a11y.raceScale}
			/>
			<Button variant="gold" size="sm" onclick={() => play()}>
				{phase === 'done' ? m.race.replay : m.race.play}
			</Button>
		</div>
	</div>

	<div class="grid min-w-0 gap-[18px] p-[22px] max-[40rem]:p-3.5">
		<!-- Legacy X.509 Lane -->
		<div
			class="grid min-w-0 gap-2.5 rounded-[var(--radius-rta)] border border-line bg-basalt-deep px-[18px] py-4 max-[40rem]:p-3.5"
		>
			<div class="flex flex-wrap items-baseline justify-between gap-2">
				<span class="text-[0.9375rem] font-semibold text-bone">{m.race.legacyName}</span>
				<span class="font-mono text-[0.8125rem] text-silver">{m.race.legacyStat}</span>
			</div>

			<div class="relative mt-3.5">
				<div
					aria-hidden="true"
					class="relative grid h-7 grid-cols-[repeat(20,minmax(0,1fr))] items-stretch gap-[3px] rounded-[var(--radius-rta)] border border-line bg-basalt p-1"
				>
					{#each Array.from({ length: PACKET_SLOTS }, (_, idx) => idx) as idx (idx)}
						<span
							class={cn(
								'origin-left rounded-[1px] transition-[background-color,opacity,transform] duration-180',
								idx < legacyFilled ? 'bg-coral' : 'bg-slate/12',
								animatingLegacyIdx === idx && 'scale-y-[1.08]'
							)}
						></span>
					{/each}
				</div>

				<span
					aria-hidden="true"
					class="pointer-events-none absolute inset-y-[-2px] left-1/2 border-l border-dashed border-coral-soft/70"
				>
					<span
						class="absolute bottom-[calc(100%+4px)] left-1/2 -translate-x-1/2 rounded-[var(--radius-rta)] border border-coral/45 bg-basalt px-1.5 py-px font-mono text-xs leading-tight whitespace-nowrap text-coral-soft max-sm:hidden"
					>
						{m.race.iw10}
					</span>
				</span>

				{#if showAck}
					<span class="rta-ack-pkt" aria-hidden="true"></span>
				{/if}
			</div>

			<div
				class="flex flex-wrap items-center justify-between gap-2 font-mono text-[0.8125rem] text-slate"
			>
				<span class="text-coral-soft">{m.race.legacyWarn}</span>
				<span>{legacyStateLabel}</span>
			</div>
		</div>

		<!-- Rootance MTC Lane -->
		<div
			class="grid min-w-0 gap-2.5 rounded-[var(--radius-rta)] border border-gold/45 bg-basalt-deep px-[18px] py-4 max-[40rem]:p-3.5"
		>
			<div class="flex flex-wrap items-baseline justify-between gap-2">
				<span class="text-[0.9375rem] font-semibold text-bone">{m.race.mtcName}</span>
				<span class="font-mono text-[0.8125rem] font-semibold text-gold">
					{m.race.mtcStat(certLabel, reductionPct)}
				</span>
			</div>

			<div class="relative">
				<div
					aria-hidden="true"
					class="relative grid h-7 grid-cols-[repeat(20,minmax(0,1fr))] items-stretch gap-[3px] rounded-[var(--radius-rta)] border border-line bg-basalt p-1"
				>
					{#each Array.from({ length: PACKET_SLOTS }, (_, idx) => idx) as idx (idx)}
						<span
							style={idx < rtaFilled
								? `--fill-pct: ${idx === RTA_PACKETS - 1 ? lastPacketPct : 100}%`
								: undefined}
							class={cn(
								'origin-left rounded-[1px] transition-[background-color,opacity,transform] duration-180',
								idx < rtaFilled
									? 'shadow-[inset_0_0_0_1px_rgba(217,164,65,0.55)] [background:linear-gradient(to_right,var(--color-gold)_var(--fill-pct),rgba(217,164,65,0.24)_var(--fill-pct))]'
									: 'bg-slate/12',
								idx < rtaFilled && animatingRta && 'scale-y-[1.08]'
							)}
						></span>
					{/each}
				</div>
				<span
					aria-hidden="true"
					class="pointer-events-none absolute inset-y-[-2px] left-1/2 border-l border-dashed border-slate/28"
				></span>
			</div>

			<div
				class="flex flex-wrap items-center justify-between gap-2 font-mono text-[0.8125rem] text-slate"
			>
				<span class="text-gold">{m.race.mtcOk(proofBytes)}</span>
				<span>{rtaStateLabel}</span>
			</div>
		</div>

		<span class="sr-only" role="status">{srAnnouncement}</span>
	</div>
</div>
