<script lang="ts">
	import { cn } from '$lib/utils'
	import { Checkbox as CheckboxPrimitive, Label } from 'bits-ui'
	import Check from './icons/Check.svelte'

	interface Props {
		id: string
		checked?: boolean
		onCheckedChange?: (checked: boolean) => void
		disabled?: boolean
		label: string
		class?: string
	}

	let {
		id,
		checked = $bindable(false),
		onCheckedChange,
		disabled = false,
		label,
		class: className
	}: Props = $props()
</script>

<div class={cn('inline-flex items-center gap-2', className)}>
	<CheckboxPrimitive.Root
		{id}
		bind:checked
		{onCheckedChange}
		{disabled}
		aria-labelledby="{id}-label"
		class={cn(
			'inline-flex size-4 shrink-0 items-center justify-center rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep text-basalt transition-colors',
			'hover:border-gold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold',
			'data-[state=checked]:border-gold data-[state=checked]:bg-gold',
			'disabled:cursor-not-allowed disabled:opacity-55'
		)}
	>
		{#snippet children({ checked: isChecked })}
			{#if isChecked}
				<Check class="size-3 stroke-[3]" />
			{/if}
		{/snippet}
	</CheckboxPrimitive.Root>
	<Label.Root
		id="{id}-label"
		for={id}
		class="cursor-pointer font-mono text-[0.8125rem] text-silver select-none hover:text-bone"
	>
		{label}
	</Label.Root>
</div>
