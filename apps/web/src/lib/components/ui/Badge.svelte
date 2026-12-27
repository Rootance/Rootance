<script lang="ts">
	import { cn } from '$lib/utils'
	import type { Snippet } from 'svelte'

	export type BadgeTone = 'neutral' | 'gold' | 'gold-solid' | 'coral'

	interface Props {
		tone?: BadgeTone
		mono?: boolean
		class?: string
		children: Snippet
	}

	let { tone = 'neutral', mono = true, class: className, children }: Props = $props()

	const tones: Record<BadgeTone, string> = {
		neutral: 'border-line-strong bg-transparent text-silver',
		gold: 'border-gold bg-gold-tint text-gold font-bold',
		'gold-solid': 'border-gold bg-gold text-basalt font-bold',
		coral: 'border-coral/50 bg-coral-tint text-coral-soft font-semibold'
	}
</script>

<span
	class={cn(
		'inline-flex shrink-0 items-center gap-1.5 rounded-[var(--radius-rta)] border px-2 py-0.5 text-xs whitespace-nowrap',
		mono && 'font-mono',
		tones[tone],
		className
	)}
>
	{@render children()}
</span>
