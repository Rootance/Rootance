<script lang="ts">
	import { cn } from '$lib/utils'
	import { Collapsible } from 'bits-ui'
	import type { Snippet } from 'svelte'

	interface Props {
		open?: boolean
		onOpenChange?: (open: boolean) => void
		summary: string
		id?: string
		class?: string
		triggerClass?: string
		contentClass?: string
		children: Snippet
	}

	let {
		open = $bindable(false),
		onOpenChange,
		summary,
		id,
		class: className,
		triggerClass,
		contentClass,
		children
	}: Props = $props()
</script>

<Collapsible.Root {id} bind:open {onOpenChange} class={cn('min-w-0', className)}>
	<Collapsible.Trigger
		class={cn(
			'group flex min-h-[46px] w-full items-center gap-3 text-left text-[0.925rem] font-[550] text-silver transition-colors hover:text-bone data-[state=open]:text-bone',
			triggerClass
		)}
	>
		<span
			aria-hidden="true"
			class="ml-0.5 inline-block size-[0.42em] flex-none -rotate-45 border-r-[1.5px] border-b-[1.5px] border-current transition-transform duration-150 group-data-[state=open]:-translate-y-0.5 group-data-[state=open]:rotate-45"
		></span>
		<span>{summary}</span>
	</Collapsible.Trigger>
	<Collapsible.Content hiddenUntilFound class={cn('rta-unfold pt-2', contentClass)}>
		{@render children()}
	</Collapsible.Content>
</Collapsible.Root>
