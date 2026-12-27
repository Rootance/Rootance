<script lang="ts">
	import { cn } from '$lib/utils'

	interface Props {
		href?: string
		ariaLabel: string
		size?: number
		interactive?: boolean
		hideWordmarkOnTiny?: boolean
		class?: string
	}

	let {
		href = '/',
		ariaLabel,
		size = 32,
		interactive = true,
		hideWordmarkOnTiny = false,
		class: className
	}: Props = $props()

	const ringRects = [
		{ x: 4, y: 4, i: 0 },
		{ x: 19, y: 4, i: 1 },
		{ x: 34, y: 4, i: 2 },
		{ x: 4, y: 19, i: 3 },
		{ x: 49, y: 19, i: 4 },
		{ x: 4, y: 34, i: 5 },
		{ x: 49, y: 34, i: 6 },
		{ x: 19, y: 49, i: 7 },
		{ x: 34, y: 49, i: 8 }
	] as const

	const tailRects = [
		{ x: 34, y: 34, i: 9 },
		{ x: 49, y: 49, i: 10 }
	] as const
</script>

<a
	{href}
	aria-label={ariaLabel}
	class={cn(
		'rta-brand-link inline-flex w-fit items-center gap-2.5 text-[1.15rem] font-[650] tracking-[-0.038em] text-bone no-underline hover:no-underline',
		className
	)}
>
	<svg
		class={cn(interactive && 'rta-brand-q', 'shrink-0')}
		viewBox="0 0 64 64"
		width={size}
		height={size}
		aria-hidden="true"
		focusable="false"
	>
		<g fill="none" stroke="#F0EFEA" stroke-opacity="0.28" stroke-width="1.5">
			<rect x="49.75" y="4.75" width="9.5" height="9.5" rx="0.75" />
			<rect x="19.75" y="19.75" width="9.5" height="9.5" rx="0.75" />
			<rect x="34.75" y="19.75" width="9.5" height="9.5" rx="0.75" />
			<rect x="19.75" y="34.75" width="9.5" height="9.5" rx="0.75" />
			<rect x="4.75" y="49.75" width="9.5" height="9.5" rx="0.75" />
		</g>
		<g fill="#F0EFEA">
			{#each ringRects as rect (rect.i)}
				<rect
					class="q-share"
					style="--i: {rect.i}"
					x={rect.x}
					y={rect.y}
					width="11"
					height="11"
					rx="1"
				/>
			{/each}
		</g>
		<g fill="#D9A441">
			{#each tailRects as rect (rect.i)}
				<rect
					class="q-share"
					style="--i: {rect.i}"
					x={rect.x}
					y={rect.y}
					width="11"
					height="11"
					rx="1"
				/>
			{/each}
		</g>
		<line
			class="q-tail"
			x1="43"
			y1="43"
			x2="51"
			y2="51"
			stroke="#D9A441"
			stroke-width="4.2"
			stroke-linecap="butt"
		/>
	</svg>
	<span class={cn(hideWordmarkOnTiny && 'max-[22rem]:hidden')}>
		Root<span class="font-normal text-silver">ance</span>
	</span>
</a>
