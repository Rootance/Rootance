<script lang="ts">
	import { Badge } from '$lib/components/ui'
	import { getI18n } from '$lib/i18n'
	import { getMotion } from '$lib/motion'
	import { cn } from '$lib/utils'

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const motion = getMotion()

	let locked = $state(false)
	let mode = $state<'idle' | 'engaged' | 'rejected'>('idle')
	let shaking = $state(false)

	let statusEl = $state<HTMLSpanElement | null>(null)
	let arrowEl = $state<HTMLSpanElement | null>(null)
	let mlBtnEl = $state<HTMLButtonElement | null>(null)
	let shakeTimer: ReturnType<typeof setTimeout> | undefined

	function engageLock() {
		const engaging = !locked
		locked = true
		mode = 'engaged'
		if (engaging && motion.enabled) {
			statusEl?.animate?.(
				[
					{ opacity: 0.45, transform: 'scale(1.04)' },
					{ opacity: 1, transform: 'scale(1)' }
				],
				{ duration: 160, easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)' }
			)
			arrowEl?.animate?.([{ translate: '0 0' }, { translate: '6px 0' }], {
				duration: 180,
				easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)'
			})
		}
	}

	function tryLegacy() {
		if (!locked) return
		mode = 'rejected'
		if (shakeTimer) clearTimeout(shakeTimer)
		shaking = false
		requestAnimationFrame(() => {
			shaking = true
			shakeTimer = setTimeout(() => {
				shaking = false
			}, 260)
		})
	}

	function resetDemo() {
		mlBtnEl?.focus()
		locked = false
		mode = 'idle'
		shaking = false
	}

	const message = $derived(
		!locked ? m.crypto.lockIdle : mode === 'rejected' ? m.crypto.lockRejected : m.crypto.lockEngaged
	)

	const tone = $derived<'idle' | 'ok' | 'err'>(
		!locked ? 'idle' : mode === 'rejected' ? 'err' : 'ok'
	)
</script>

<div
	class="flex flex-col gap-3 rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-4 max-[40rem]:p-3"
>
	<div class="flex flex-wrap items-center justify-between gap-2 font-mono text-[0.8125rem]">
		<span class="text-slate">{m.crypto.lockPolicy}</span>
		<span bind:this={statusEl} class="inline-flex">
			<Badge tone={locked ? 'gold-solid' : 'neutral'}>
				{locked ? m.crypto.modeLocked : m.crypto.modeDual}
			</Badge>
		</span>
	</div>

	<div
		class="grid flex-1 grid-cols-[1fr_auto_1fr] items-stretch gap-2 max-[40rem]:flex max-[40rem]:flex-col max-[40rem]:items-stretch"
	>
		<button
			type="button"
			onclick={tryLegacy}
			class={cn(
				'min-h-10 rounded-[var(--radius-rta)] border px-2 py-2.5 font-mono text-[0.8125rem] transition-[background-color,border-color,opacity] duration-120',
				!locked
					? 'border-gold bg-gold-tint font-semibold text-gold'
					: 'border-dashed border-line-strong bg-titanium text-bone opacity-45 hover:opacity-70',
				shaking && 'rta-ratchet-shake'
			)}
		>
			{m.crypto.btnEs}
		</button>

		<span
			bind:this={arrowEl}
			aria-hidden="true"
			class="self-center font-mono text-slate max-[40rem]:hidden"
		>
			→
		</span>

		<button
			bind:this={mlBtnEl}
			type="button"
			onclick={engageLock}
			class={cn(
				'min-h-10 rounded-[var(--radius-rta)] border px-2 py-2.5 font-mono text-[0.8125rem] transition-[background-color,border-color,opacity] duration-120',
				locked
					? 'border-gold bg-gold-tint font-semibold text-gold'
					: 'border-line-strong bg-titanium text-bone hover:border-gold hover:bg-titanium-raised'
			)}
		>
			{m.crypto.btnMl}
		</button>
	</div>

	<div
		role="status"
		class={cn(
			'flex min-h-6 flex-wrap items-center justify-between gap-2.5 font-mono text-[0.8125rem] max-[40rem]:flex-col max-[40rem]:items-start',
			tone === 'idle' && 'text-silver',
			tone === 'ok' && 'text-gold',
			tone === 'err' && 'text-coral-soft'
		)}
	>
		<span>{message}</span>
		{#if locked}
			<button
				type="button"
				onclick={resetDemo}
				class="border-0 bg-transparent py-0.5 font-mono text-[0.8125rem] whitespace-nowrap text-bone underline underline-offset-4 hover:text-gold"
			>
				{m.crypto.lockReset}
			</button>
		{/if}
	</div>
</div>
