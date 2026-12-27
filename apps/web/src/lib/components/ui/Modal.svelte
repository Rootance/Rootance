<script lang="ts">
	import { getI18n } from '$lib/i18n'
	import { cn } from '$lib/utils'
	import { Dialog } from 'bits-ui'
	import type { Snippet } from 'svelte'
	import Close from './icons/Close.svelte'

	interface Props {
		open?: boolean
		onOpenChange?: (open: boolean) => void
		title: string
		description?: string
		contentClass?: string
		children: Snippet
		footer?: Snippet
	}

	let {
		open = $bindable(false),
		onOpenChange,
		title,
		description,
		contentClass,
		children,
		footer
	}: Props = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)
</script>

<Dialog.Root bind:open {onOpenChange}>
	<Dialog.Portal>
		<Dialog.Overlay
			class="fixed inset-0 z-50 bg-basalt-deep/80 data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:animate-in data-[state=open]:fade-in-0"
		/>
		<Dialog.Content
			class={cn(
				'fixed top-[45%] left-1/2 z-50 flex max-h-[85dvh] w-[calc(100vw-32px)] max-w-xl -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-[var(--radius-rta)] border border-line-strong bg-titanium text-bone shadow-[0_20px_60px_-15px_rgba(0,0,0,0.8)]',
				'data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95 data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-95',
				contentClass
			)}
		>
			<div
				class="flex items-start justify-between gap-4 border-b border-line bg-basalt-deep px-5 py-4"
			>
				<div class="min-w-0">
					<Dialog.Title class="text-base font-semibold text-bone">{title}</Dialog.Title>
					{#if description}
						<Dialog.Description class="mt-1 text-sm text-silver">{description}</Dialog.Description>
					{/if}
				</div>
				<Dialog.Close
					aria-label={m.ui.close}
					class="inline-flex size-8 shrink-0 items-center justify-center rounded-[var(--radius-rta)] text-slate transition-colors hover:bg-titanium-raised hover:text-bone"
				>
					<Close />
				</Dialog.Close>
			</div>
			<div class="flex-1 rta-scrollbar overflow-y-auto p-5">
				{@render children()}
			</div>
			{#if footer}
				<div
					class="flex items-center justify-end gap-2.5 border-t border-line bg-basalt-deep px-5 py-3.5"
				>
					{@render footer()}
				</div>
			{/if}
		</Dialog.Content>
	</Dialog.Portal>
</Dialog.Root>
