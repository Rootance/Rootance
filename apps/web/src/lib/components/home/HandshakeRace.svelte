<script lang="ts">
	import { Button, ToggleGroup } from '$lib/components/ui'
	import { getI18n } from '$lib/i18n'
	import { getMotion } from '$lib/motion'
	import { cn } from '$lib/utils'
	import { onDestroy } from 'svelte'

	type ScaleKey = '1k' | '1m' | '100m'
	type RacePhase = 'idle' | 'rta-done' | 'stalled' | 'done'

	const RACE_SCALES: Record<ScaleKey, { bytes: number; reduction: string; fillPct: number }> = {
		'1k': { bytes: 429, reduction: '97.9%', fillPct: 29 },
		'1m': { bytes: 748, reduction: '96.3%', fillPct: 51 },
		'100m': { bytes: 960, reduction: '95.2%', fillPct: 66 }
	}

	const PACKET_SLOTS = 20
	const LEGACY_PACKETS = 14
	const RTA_PACKETS = 1

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const motion = getMotion()

	let scale = $state<ScaleKey>('100m')
	let phase = $state<RacePhase>('idle')
	let legacyFilled = $state(LEGACY_PACKETS)
	let rtaFilled = $state(RTA_PACKETS)
	let animatingLegacyIdx = $state<number | null>(null)
	let animatingRta = $state(false)
	let showAck = $state(false)
	let srAnnouncement = $state('')
	let srToggle = false
	let timers: Array<ReturnType<typeof setTimeout>> = []

	const cfg = $derived(RACE_SCALES[scale])

	const scaleItems = $derived([
		{ value: '1k' as const, label: m.race.scale1k },
		{ value: '1m' as const, label: m.race.scale1m },
		{ value: '100m' as const, label: m.race.scale100m }
	])

	const legacyStateLabel = $derived(
		phase === 'stalled' ? m.race.stalled : phase === 'done' ? m.race.legacyDone : m.race.ready
	)

	const rtaStateLabel = $derived(phase === 'idle' ? m.race.ready : m.race.qtnDone)

	function clearTimers() {
		for (const id of timers) clearTimeout(id)
		timers = []
		showAck = false
		animatingLegacyIdx = null
		animatingRta = false
	}

	function announceDone() {
		srToggle = !srToggle
		const base = m.race.srDone(cfg.bytes)
		srAnnouncement = srToggle ? base : `${base}\u00A0`
	}

	function play() {
		clearTimers()

		if (!motion.enabled) {
			legacyFilled = LEGACY_PACKETS
			rtaFilled = RTA_PACKETS
			phase = 'done'
			announceDone()
			return
		}

		legacyFilled = 0
		rtaFilled = 0
		phase = 'idle'

		timers.push(
			setTimeout(() => {
				rtaFilled = RTA_PACKETS
				animatingRta = true
				if (phase === 'idle') phase = 'rta-done'
			}, 95)
		)
		timers.push(
			setTimeout(() => {
				animatingRta = false
			}, 320)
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
						announceDone()
					}
				}, delay)
			)
		}
	}

	function onScaleChange(next: ScaleKey) {
		scale = next
		play()
	}

	onDestroy(clearTimers)
</script>

<div
	class="overflow-hidden rounded-[var(--radius-rta)] border border-t-2 border-line border-t-gold bg-titanium"
>
	<div
		class="flex flex-wrap items-center justify-between gap-3.5 border-b border-line bg-basalt-deep px-[22px] py-[18px] max-[40rem]:grid max-[40rem]:grid-cols-1 max-[40rem]:p-3.5"
	>
		<div class="min-w-0">
			<h3 class="text-[1.0625rem] font-semibold text-bone">{m.race.title}</h3>
			<p class="mt-1 text-sm text-silver">{m.race.sub}</p>
		</div>

		<div class="flex min-w-0 flex-wrap items-center gap-2">
			<ToggleGroup
				items={scaleItems}
				value={scale}
				onValueChange={onScaleChange}
				ariaLabel={m.a11y.raceScale}
			/>
			<Button variant="gold" size="sm" onclick={play}>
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
				<span class="text-[0.9375rem] font-semibold text-bone">{m.race.qtnName}</span>
				<span class="font-mono text-[0.8125rem] font-semibold text-gold">
					{m.race.qtnStat(cfg.bytes, cfg.reduction)}
				</span>
			</div>

			<div class="relative">
				<div
					aria-hidden="true"
					class="relative grid h-7 grid-cols-[repeat(20,minmax(0,1fr))] items-stretch gap-[3px] rounded-[var(--radius-rta)] border border-line bg-basalt p-1"
				>
					{#each Array.from({ length: PACKET_SLOTS }, (_, idx) => idx) as idx (idx)}
						<span
							style={idx < rtaFilled ? `--fill-pct: ${cfg.fillPct}%` : undefined}
							class={cn(
								'origin-left rounded-[1px] transition-[background-color,opacity,transform] duration-180',
								idx < rtaFilled
									? 'shadow-[inset_0_0_0_1px_rgba(217,164,65,0.55)] [background:linear-gradient(to_right,var(--color-gold)_var(--fill-pct,66%),rgba(217,164,65,0.24)_var(--fill-pct,66%))]'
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
				<span class="text-gold">{m.race.qtnOk}</span>
				<span>{rtaStateLabel}</span>
			</div>
		</div>

		<span class="sr-only" role="status">{srAnnouncement}</span>
	</div>
</div>
