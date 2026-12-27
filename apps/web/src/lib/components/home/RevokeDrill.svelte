<script lang="ts">
	import { Badge, Button } from '$lib/components/ui'
	import { getI18n } from '$lib/i18n'
	import { getMotion } from '$lib/motion'
	import { cn } from '$lib/utils'
	import { onDestroy } from 'svelte'

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const motion = getMotion()

	let phase = $state<'idle' | 'running' | 'done'>('idle')
	let completedSteps = $state(0)
	let badgeWrap = $state<HTMLSpanElement | null>(null)
	let timers: Array<ReturnType<typeof setTimeout>> = []

	const steps = $derived([m.crypto.revStep1, m.crypto.revStep2, m.crypto.revStep3])

	function clearTimers() {
		for (const id of timers) clearTimeout(id)
		timers = []
	}

	function runOrReset() {
		clearTimers()

		if (phase !== 'idle') {
			phase = 'idle'
			completedSteps = 0
			return
		}

		if (!motion.enabled) {
			phase = 'done'
			completedSteps = 3
			return
		}

		phase = 'running'
		completedSteps = 0

		for (let idx = 0; idx < 3; idx += 1) {
			timers.push(
				setTimeout(
					() => {
						completedSteps = idx + 1
						if (idx === 2) {
							phase = 'done'
							badgeWrap?.animate?.([{ scale: '1.16' }, { scale: '1' }], {
								duration: 160,
								easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)'
							})
						}
					},
					150 + idx * 210
				)
			)
		}
	}

	onDestroy(clearTimers)

	const statusText = $derived(
		phase === 'idle'
			? m.crypto.revIdle
			: phase === 'running'
				? m.crypto.revRunning
				: m.crypto.revComplete
	)
</script>

<div
	class="flex flex-col gap-3 rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-4 max-[40rem]:p-3"
>
	<div class="flex flex-wrap items-center justify-between gap-2 font-mono text-[0.8125rem]">
		<span class="text-slate">{m.crypto.revWallet}</span>
		<span bind:this={badgeWrap} class="inline-flex">
			<Badge tone={phase === 'done' ? 'gold' : 'neutral'}>
				{phase === 'done' ? m.crypto.revDoneBadge : m.crypto.revActive}
			</Badge>
		</span>
	</div>

	<div class="grid grid-cols-1 gap-2">
		{#each steps as stepLabel, idx (idx)}
			<div
				data-done={idx < completedSteps}
				class={cn(
					'rta-revoke-step rounded-[var(--radius-rta)] border bg-titanium py-[9px] pr-7 pl-2.5 font-mono text-xs leading-[1.4] transition-[border-color,background-color,color] duration-180',
					idx < completedSteps ? 'border-gold text-bone' : 'border-line text-slate'
				)}
			>
				{stepLabel}
			</div>
		{/each}
	</div>

	<div class="flex flex-wrap items-center justify-between gap-2.5">
		<Button variant="micro" onclick={runOrReset}>
			{phase === 'idle' ? m.crypto.revBtn : m.crypto.revResetBtn}
		</Button>
		<span role="status" class="font-mono text-[0.8125rem] text-gold">{statusText}</span>
	</div>
</div>
