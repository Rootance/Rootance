<script lang="ts" generics="T extends string">
	import { cn } from '$lib/utils'
	import { Tabs } from 'bits-ui'

	interface Item {
		value: T
		label: string
		count?: number
	}

	interface Props {
		items: Item[]
		value: T
		onValueChange?: (value: T) => void
		class?: string
	}

	let { items, value = $bindable(), onValueChange, class: className }: Props = $props()
</script>

<Tabs.Root
	value={value as string}
	onValueChange={(v) => {
		value = v as T
		onValueChange?.(v as T)
	}}
	class={cn('inline-block', className)}
>
	<Tabs.List
		class="inline-flex flex-wrap gap-1 rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-1"
	>
		{#each items as item (item.value)}
			<Tabs.Trigger
				value={item.value}
				class={cn(
					'rounded-[var(--radius-rta)] px-3 py-1.5 font-mono text-xs font-medium whitespace-nowrap text-silver transition-colors',
					'hover:text-bone data-[state=active]:bg-gold-tint data-[state=active]:font-semibold data-[state=active]:text-gold'
				)}
			>
				{item.label}{#if item.count !== undefined}<span class="ml-1.5 opacity-75">
						{item.count}
					</span>{/if}
			</Tabs.Trigger>
		{/each}
	</Tabs.List>
</Tabs.Root>
