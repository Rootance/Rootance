<script lang="ts">
	import { cn, type WithElementRef } from '$lib/utils'
	import type { HTMLInputAttributes } from 'svelte/elements'

	type Props = WithElementRef<HTMLInputAttributes, HTMLInputElement>

	let { ref = $bindable(null), value = $bindable(''), class: className, ...rest }: Props = $props()
</script>

<input
	bind:this={ref}
	bind:value
	class={cn(
		'min-h-10 w-full rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep px-3 py-2 font-mono text-sm text-bone',
		'placeholder:text-slate focus:border-gold focus:ring-0 focus:outline-none',
		'aria-[invalid=true]:border-coral',
		'max-sm:text-base',
		className
	)}
	{...rest}
/>
