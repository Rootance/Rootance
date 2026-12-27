<script lang="ts" generics="T extends string">
	import { cn } from '$lib/utils'
	import { DropdownMenu } from 'bits-ui'
	import type { Snippet } from 'svelte'
	import Check from './icons/Check.svelte'
	import ChevronDown from './icons/ChevronDown.svelte'

	let {
		items,
		value = $bindable(),
		onSelect,
		ariaLabel,
		title,
		align = 'start',
		sideOffset = 6,
		trigger,
		class: className
	}: {
		items: { value: T; label: string }[]
		value: T
		onSelect?: (value: T) => void
		ariaLabel?: string
		title?: string
		align?: 'start' | 'center' | 'end'
		sideOffset?: number
		trigger?: Snippet
		class?: string
	} = $props()

	let open = $state(false)

	const selected = $derived(items.find((item) => item.value === value))

	function pick(next: T) {
		if (onSelect) onSelect(next)
		else value = next
	}
</script>

<DropdownMenu.Root bind:open>
	<DropdownMenu.Trigger
		aria-label={ariaLabel}
		title={title ?? selected?.label}
		class={cn(
			'group items-center gap-1.5 transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold',
			trigger
				? 'inline-flex rounded-[var(--radius-rta)] text-silver hover:text-bone data-[state=open]:text-bone'
				: 'flex min-h-10 justify-between rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep px-3 py-2 text-sm text-bone hover:border-gold data-[state=open]:border-gold',
			className
		)}
	>
		{#if trigger}
			{@render trigger()}
		{:else}
			<span class="truncate">{selected?.label ?? value}</span>
			<ChevronDown class="text-slate group-data-[state=open]:rotate-180" />
		{/if}
	</DropdownMenu.Trigger>

	<DropdownMenu.Portal>
		<DropdownMenu.Content
			{sideOffset}
			{align}
			class={cn(
				'z-50 flex max-h-[min(60vh,420px)] min-w-[8rem] flex-col rounded-[var(--radius-rta)] border border-line-strong bg-titanium p-1 text-bone shadow-[0_12px_36px_-8px_rgba(0,0,0,0.65)]',
				'data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95 data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-95'
			)}
		>
			<div class="min-h-0 flex-1 overflow-y-auto">
				{#each items as item (item.value)}
					<DropdownMenu.Item
						onSelect={() => pick(item.value)}
						class={cn(
							'flex cursor-pointer items-center justify-between gap-4 rounded-[var(--radius-rta)] px-2.5 py-1.5 text-sm whitespace-nowrap transition-colors outline-none select-none data-[highlighted]:bg-titanium-raised',
							item.value === value ? 'font-medium text-gold' : 'text-silver hover:text-bone'
						)}
					>
						<span>{item.label}</span>
						{#if item.value === value}
							<Check class="size-3.5 text-gold" />
						{/if}
					</DropdownMenu.Item>
				{/each}
			</div>
		</DropdownMenu.Content>
	</DropdownMenu.Portal>
</DropdownMenu.Root>
