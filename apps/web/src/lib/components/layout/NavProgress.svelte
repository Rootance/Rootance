<script lang="ts">
	import { navigating } from '$app/state'
	import { getMotion } from '$lib/motion'
	import { SPINNER_DELAY_MS } from '$lib/components/ui/pending.svelte'

	const CEILING = 90
	const TICK_MS = 200
	const EASE = 0.12
	const FADE_MS = 220

	const motion = getMotion()

	let active = $state(false)
	let progress = $state(0)

	$effect(() => {
		if (!navigating.to) {
			if (!active) return
			progress = 100
			const clear = setTimeout(() => {
				active = false
				progress = 0
			}, FADE_MS)
			return () => clearTimeout(clear)
		}

		progress = 0
		let creep: ReturnType<typeof setInterval> | undefined
		const reveal = setTimeout(() => {
			active = true
			progress = 12
			creep = setInterval(() => {
				progress += (CEILING - progress) * EASE
			}, TICK_MS)
		}, SPINNER_DELAY_MS)

		return () => {
			clearTimeout(reveal)
			if (creep) clearInterval(creep)
		}
	})

	const duration = $derived(motion.enabled ? TICK_MS : 0)
</script>

{#if active}
	<div aria-hidden="true" class="pointer-events-none fixed inset-x-0 top-0 z-60 h-0.5">
		<div
			class="h-full bg-gold"
			style="width: {progress}%; opacity: {progress >= 100
				? 0
				: 1}; transition: width {duration}ms ease-out, opacity {FADE_MS}ms ease-out"
		></div>
	</div>
{/if}
