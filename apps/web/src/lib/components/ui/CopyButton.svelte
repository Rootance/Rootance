<script lang="ts">
	import { getI18n } from '$lib/i18n'
	import { cn } from '$lib/utils'
	import { onDestroy } from 'svelte'

	interface Props {
		text: string
		srContext?: string
		disabled?: boolean
		class?: string
	}

	let { text, srContext, disabled = false, class: className }: Props = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)

	let status = $state<'idle' | 'copied' | 'failed'>('idle')
	let liveAnnouncement = $state('')
	let timer: ReturnType<typeof setTimeout> | undefined
	let announcementToggle = false

	function legacyCopy(value: string): boolean {
		const previousFocus = document.activeElement as HTMLElement | null
		const field = document.createElement('textarea')
		field.value = value
		field.setAttribute('readonly', '')
		field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0'
		document.body.append(field)
		field.select()
		try {
			return document.execCommand('copy')
		} finally {
			field.remove()
			previousFocus?.focus?.({ preventScroll: true })
		}
	}

	async function handleCopy() {
		const trimmed = text.trim()
		if (!trimmed) return

		let ok: boolean
		try {
			if (navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(trimmed)
				ok = true
			} else {
				ok = legacyCopy(trimmed)
			}
		} catch {
			try {
				ok = legacyCopy(trimmed)
			} catch {
				ok = false
			}
		}

		if (timer) clearTimeout(timer)
		status = ok ? 'copied' : 'failed'

		// Alternate trailing NBSP so repeated clicks still announce in screen readers.
		announcementToggle = !announcementToggle
		const baseMsg = ok ? m.ui.copied : m.ui.copyFail
		liveAnnouncement = announcementToggle ? baseMsg : `${baseMsg}\u00A0`

		timer = setTimeout(() => {
			status = 'idle'
			liveAnnouncement = ''
		}, 1800)
	}

	onDestroy(() => {
		if (timer) clearTimeout(timer)
	})

	const labelText = $derived(
		status === 'copied' ? `✓ ${m.ui.copied}` : status === 'failed' ? m.ui.copyFail : m.ui.copy
	)
</script>

<span class="relative inline-flex shrink-0 items-center">
	<button
		type="button"
		{disabled}
		onclick={handleCopy}
		data-copied={status === 'copied' ? '' : undefined}
		data-failed={status === 'failed' ? '' : undefined}
		class={cn(
			'min-h-7 min-w-[62px] rounded-[var(--radius-rta)] border border-line-strong bg-titanium px-2.5 py-1 font-mono text-[0.8125rem] whitespace-nowrap text-bone transition-colors duration-120',
			'not-disabled:hover:border-gold not-disabled:hover:bg-titanium-raised',
			status === 'copied' && 'border-gold bg-gold text-basalt',
			status === 'failed' && 'border-coral bg-coral text-white',
			className
		)}
	>
		<span>{labelText}</span>
		{#if srContext}
			<span class="sr-only"> {srContext}</span>
		{/if}
	</button>
	<span
		role="status"
		class={cn(
			'pointer-events-none absolute right-0 bottom-[calc(100%+6px)] rounded-[var(--radius-rta)] px-2 py-0.5 font-mono text-xs font-semibold whitespace-nowrap transition-[opacity,transform] duration-150',
			status === 'idle' && 'translate-y-0.5 opacity-0',
			status === 'copied' && 'translate-y-0 bg-bone text-basalt opacity-100',
			status === 'failed' && 'translate-y-0 bg-coral text-white opacity-100'
		)}
	>
		{liveAnnouncement}
	</span>
</span>
