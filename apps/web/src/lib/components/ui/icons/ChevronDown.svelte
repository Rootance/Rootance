<script lang="ts">
	import { cn } from '$lib/utils'

	let { class: className }: { class?: string } = $props()
</script>

<svg
	class={cn('size-4 flex-none transition-transform duration-200', className)}
	viewBox="0 0 24 24"
	fill="none"
	stroke="currentColor"
	stroke-width="2"
	stroke-linecap="round"
	stroke-linejoin="round"
	aria-hidden="true"
>
	<path d="m6 9 6 6 6-6" />
</svg>
