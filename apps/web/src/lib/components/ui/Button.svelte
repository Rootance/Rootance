<script lang="ts">
	import { cn, type WithElementRef } from '$lib/utils'
	import { Button as ButtonPrimitive } from 'bits-ui'
	import type { HTMLAnchorAttributes, HTMLButtonAttributes } from 'svelte/elements'
	import { delayedPending } from './pending.svelte'
	import Spinner from './Spinner.svelte'

	type Props = WithElementRef<
		HTMLButtonAttributes & HTMLAnchorAttributes,
		HTMLButtonElement | HTMLAnchorElement
	> & {
		variant?: 'gold' | 'outline' | 'micro' | 'ghost' | 'danger'
		size?: 'xs' | 'sm' | 'md' | 'lg'
		loading?: boolean
	}

	let {
		ref = $bindable(null),
		variant = 'gold',
		size = 'md',
		class: className,
		href,
		type = 'button',
		loading = false,
		disabled = false,
		children,
		...rest
	}: Props = $props()

	const spinning = delayedPending(() => loading)

	const variants = {
		gold: 'bg-gold text-basalt border border-gold not-disabled:hover:bg-gold-hover not-disabled:hover:border-gold-hover font-semibold',
		outline:
			'bg-transparent text-bone border border-line-strong not-disabled:hover:border-gold not-disabled:hover:bg-titanium-raised font-medium',
		micro:
			'bg-basalt-deep text-bone border border-line-strong font-mono not-disabled:hover:border-gold not-disabled:hover:bg-titanium-raised aria-[pressed=true]:border-gold aria-[pressed=true]:bg-gold-tint aria-[pressed=true]:text-gold aria-[pressed=true]:font-semibold',
		ghost:
			'bg-transparent text-silver border border-transparent not-disabled:hover:text-bone not-disabled:hover:bg-titanium-raised/70 font-medium',
		danger:
			'bg-coral-tint text-coral-soft border border-coral/50 not-disabled:hover:bg-coral/20 font-medium'
	}

	const sizes = {
		xs: 'min-h-8 px-2.5 py-1 text-[0.8125rem] rounded-[var(--radius-rta)]',
		sm: 'min-h-[34px] px-3.5 py-1.5 text-sm rounded-[var(--radius-rta)]',
		md: 'min-h-[42px] px-[18px] py-2.5 text-sm rounded-[var(--radius-rta)]',
		lg: 'min-h-12 px-[22px] py-3 text-[0.955rem] rounded-[var(--radius-rta)]'
	}

	const cls = $derived(
		cn(
			'inline-flex items-center justify-center gap-2 leading-none whitespace-nowrap transition-[background-color,border-color,color,transform] duration-150',
			'active:translate-y-px',
			'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold',
			variants[variant],
			sizes[size],
			loading && 'disabled:cursor-wait disabled:opacity-100',
			loading && href && 'pointer-events-none',
			className
		)
	)
</script>

{#snippet content()}
	{#if spinning.current}
		<Spinner />
	{/if}
	{@render children?.()}
{/snippet}

{#if href}
	<ButtonPrimitive.Root
		bind:ref
		{href}
		class={cls}
		disabled={disabled || loading}
		aria-busy={loading || undefined}
		{...rest}
	>
		{@render content()}
	</ButtonPrimitive.Root>
{:else}
	<ButtonPrimitive.Root
		bind:ref
		{type}
		class={cls}
		disabled={disabled || loading}
		aria-busy={loading || undefined}
		{...rest}
	>
		{@render content()}
	</ButtonPrimitive.Root>
{/if}
