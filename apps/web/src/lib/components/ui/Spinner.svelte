<script lang="ts">
	import { cn } from '$lib/utils'

	let { class: className }: { class?: string } = $props()
</script>

<span
	aria-hidden="true"
	class={cn(
		'inline-block size-[1em] shrink-0 animate-spin rounded-full',
		'border-[1.5px] border-current/25 border-t-current',
		'motion-reduce:[animation-duration:1.8s]',
		className
	)}
></span>
