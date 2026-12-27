<script lang="ts">
	import { cn } from '$lib/utils'
	import { WORDMARK_PATH, WORDMARK_WIDTH } from './wordmark'

	interface Props {
		href?: string
		ariaLabel: string
		interactive?: boolean
		hideWordmarkOnTiny?: boolean
		class?: string
	}

	let {
		href = '/',
		ariaLabel,
		interactive = true,
		hideWordmarkOnTiny = false,
		class: className
	}: Props = $props()
</script>

<a
	{href}
	aria-label={ariaLabel}
	class={cn('inline-flex w-fit items-center gap-2.5', interactive && 'rta-brand-link', className)}
>
	<!-- Compact Quorum R: 12-unit grid, pixel-aligned at 24 px. -->
	<svg class="size-6 shrink-0" viewBox="0 0 12 12" aria-hidden="true" focusable="false">
		<path fill="var(--color-bone)" d="M0 0H12V6H9V3H3V6H6V9H3V12H0Z" />
		<path class="rta-brand-leg" fill="var(--color-gold)" d="M6 6H9L12 9V12H9L6 9Z" />
	</svg>
	<svg
		class={cn('h-[17px] w-auto shrink-0', hideWordmarkOnTiny && 'max-[22rem]:hidden')}
		viewBox="0 -72 {WORDMARK_WIDTH} 74"
		aria-hidden="true"
		focusable="false"
	>
		<path fill="var(--color-bone)" d={WORDMARK_PATH} />
	</svg>
</a>
