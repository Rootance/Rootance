<script lang="ts">
	import { cn } from '$lib/utils'
	import type { Snippet } from 'svelte'
	import type { HTMLAttributes } from 'svelte/elements'

	type Props = HTMLAttributes<HTMLDivElement> & {
		variant?: 'titanium' | 'deep' | 'alt'
		class?: string
		children: Snippet
	}

	let { variant = 'titanium', class: className, children, ...rest }: Props = $props()

	const variants = {
		titanium: 'bg-titanium border border-line',
		deep: 'bg-basalt-deep border border-line',
		alt: 'bg-basalt-alt border border-line'
	}
</script>

<div class={cn('rounded-[var(--radius-rta)]', variants[variant], className)} {...rest}>
	{@render children()}
</div>
