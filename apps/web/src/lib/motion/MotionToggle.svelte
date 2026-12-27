<script lang="ts">
	import { getI18n } from '$lib/i18n'
	import { cn } from '$lib/utils'
	import { getMotion } from './state.svelte'

	let { class: className }: { class?: string } = $props()

	const i18n = getI18n()
	const motion = getMotion()

	const label = $derived(motion.enabled ? i18n.m.motion.pause : i18n.m.motion.play)
</script>

<button
	type="button"
	onclick={() => motion.toggle()}
	title={label}
	class={cn(
		'relative inline-grid size-8 shrink-0 place-items-center rounded-[var(--radius-rta)] border border-line bg-basalt-deep text-slate transition-[border-color,color] duration-150',
		'hover:border-gold hover:text-bone',
		className
	)}
>
	{#if motion.enabled}
		<svg class="size-2.5" viewBox="0 0 10 10" fill="currentColor" aria-hidden="true">
			<rect x="0" y="0" width="3.5" height="10" />
			<rect x="6.5" y="0" width="3.5" height="10" />
		</svg>
	{:else}
		<svg class="size-2.5" viewBox="0 0 10 10" fill="currentColor" aria-hidden="true">
			<polygon points="1,0 10,5 1,10" />
		</svg>
	{/if}
	<span class="sr-only">{label}</span>
</button>
