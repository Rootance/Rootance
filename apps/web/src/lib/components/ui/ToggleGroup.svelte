<script lang="ts" generics="T extends string">
	import { cn } from '$lib/utils'
	import { ToggleGroup } from 'bits-ui'

	interface Item {
		value: T
		label: string
		lang?: string
	}

	interface Props {
		items: Item[]
		value: T
		onValueChange?: (value: T) => void
		ariaLabel?: string
		variant?: 'micro' | 'ghost'
		class?: string
		itemClass?: string
	}

	let {
		items,
		value = $bindable(),
		onValueChange,
		ariaLabel,
		variant = 'micro',
		class: className,
		itemClass
	}: Props = $props()

	function handleChange(next: string) {
		// Prevent deselecting the active single option.
		if (!next) return
		value = next as T
		onValueChange?.(next as T)
	}
</script>

<ToggleGroup.Root
	type="single"
	value={value as string}
	onValueChange={handleChange}
	aria-label={ariaLabel}
	class={cn('inline-flex flex-wrap items-center gap-1.5', className)}
>
	{#each items as item (item.value)}
		<ToggleGroup.Item
			value={item.value}
			lang={item.lang}
			class={cn(
				'transition-colors duration-120 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold',
				variant === 'micro'
					? 'min-h-8 rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep px-2.5 py-1.5 font-mono text-[0.8125rem] whitespace-nowrap text-bone hover:border-gold hover:bg-titanium-raised data-[state=on]:border-gold data-[state=on]:bg-gold-tint data-[state=on]:font-semibold data-[state=on]:text-gold max-sm:min-h-[38px] max-sm:whitespace-normal'
					: 'inline-flex min-h-10 items-center px-1.5 text-[0.83rem] font-medium text-slate hover:text-bone data-[state=on]:text-bone data-[state=on]:underline data-[state=on]:underline-offset-[5px]',
				itemClass
			)}
		>
			{item.label}
		</ToggleGroup.Item>
	{/each}
</ToggleGroup.Root>
