<script lang="ts">
	import { Button } from '$lib/components/ui'
	import { getI18n } from '$lib/i18n'
	import {
		CANONICAL_QUORUM,
		countOnlineShares,
		isCanonicalQuorum,
		isTailBridgeActive,
		PEN_ORDER,
		type ShareKind
	} from '$lib/lattice/quorum'
	import { getMotion } from '$lib/motion'
	import { cn } from '$lib/utils'

	interface Props {
		quorumState: readonly ShareKind[]
		valid: boolean
		onToggle: (index: number) => void
		onStepFaultOrReset: () => void
		stageEl?: HTMLElement | null
		gridEl?: HTMLElement | null
		controlsEl?: HTMLElement | null
	}

	let {
		quorumState,
		valid,
		onToggle,
		onStepFaultOrReset,
		stageEl = $bindable(null),
		gridEl = $bindable(null),
		controlsEl = $bindable(null)
	}: Props = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const motion = getMotion()

	let focusedIndex = $state(0)
	const buttonRefs: Array<HTMLButtonElement | null> = Array.from({ length: 16 }, () => null)
	let bridgeEl = $state<HTMLSpanElement | null>(null)
	let impacts: Animation[] = []

	const onlineCount = $derived(countOnlineShares(quorumState))
	const atDefault = $derived(isCanonicalQuorum(quorumState))
	const bridgeActive = $derived(isTailBridgeActive(quorumState))

	$effect(() => {
		if (!motion.enabled || !valid) {
			for (const effect of impacts) effect.cancel()
			impacts = []
		}
	})

	export function triggerImpact(type: 'arrive' | 'seal', index: number) {
		if (!motion.enabled || !valid || !quorumState[index]) return
		const isSeal = type === 'seal'
		const target = isSeal ? bridgeEl : buttonRefs[index]
		if (!target || typeof target.animate !== 'function' || target.matches(':focus-visible')) return
		const effect = target.animate(
			isSeal
				? [{ opacity: 0.4 }, { opacity: 1 }]
				: [{ scale: '1' }, { scale: '0.9', offset: 0.32 }, { scale: '1' }],
			{ duration: isSeal ? 260 : 210, easing: 'ease-out' }
		)
		impacts.push(effect)
		effect.onfinish = () => {
			impacts = impacts.filter((item) => item !== effect)
		}
	}

	function handleKeydown(event: KeyboardEvent, index: number) {
		if (event.metaKey || event.altKey || event.ctrlKey) return
		const nextMap: Record<string, number> = {
			ArrowRight: index + 1,
			ArrowLeft: index - 1,
			ArrowDown: index + 4,
			ArrowUp: index - 4,
			Home: 0,
			End: 15
		}
		const target = nextMap[event.key]
		if (target === undefined) return
		event.preventDefault()
		const wrapped = (target + 16) % 16
		focusedIndex = wrapped
		buttonRefs[wrapped]?.focus()
	}
</script>

<aside
	id="quorum-plate"
	data-valid={valid}
	aria-label={m.a11y.quorumPlate}
	class="rta-quorum-plate relative isolate text-center [--q-size:clamp(200px,19vw,272px)] max-[48rem]:[--q-size:clamp(178px,49vw,224px)]"
>
	<a
		href="#why"
		class="sr-only absolute top-0 left-4 z-20 rounded-[var(--radius-rta)] bg-gold px-3.5 py-2 font-mono text-sm font-semibold text-basalt focus:not-sr-only"
	>
		{m.hero.skipDemo}
	</a>

	<div
		bind:this={stageEl}
		class="relative min-h-[calc(var(--q-size)+64px)] py-8 max-[48rem]:min-h-[calc(var(--q-size)+48px)] max-[48rem]:py-6"
	>
		<div
			bind:this={gridEl}
			id="quorum-grid"
			role="group"
			aria-label={m.a11y.quorumGrid}
			aria-describedby="quorum-hint"
			class="relative mx-auto grid aspect-square w-[var(--q-size)] grid-cols-4 grid-rows-4 gap-[calc(var(--q-size)/14)]"
		>
			<span
				bind:this={bridgeEl}
				aria-hidden="true"
				class={cn(
					'rta-lattice-bridge pointer-events-none absolute top-[76.786%] left-[76.786%] z-10 h-[6%] w-[15%] -translate-x-1/2 -translate-y-1/2 rotate-45',
					valid ? 'bg-gold' : 'bg-coral',
					!bridgeActive && 'invisible'
				)}
			></span>

			{#each quorumState as share, i (i)}
				<button
					bind:this={buttonRefs[i]}
					type="button"
					tabindex={focusedIndex === i ? 0 : -1}
					aria-pressed={share > 0}
					aria-label={m.quorum.share(Math.floor(i / 4) + 1, (i % 4) + 1)}
					style="--i: {PEN_ORDER.indexOf(i)}"
					onfocus={() => (focusedIndex = i)}
					onkeydown={(e) => handleKeydown(e, i)}
					onclick={() => onToggle(i)}
					class={cn(
						'rta-share-btn rounded-[2px] border p-0 transition-[background-color,border-color,transform] duration-150',
						'hover:scale-[0.94] hover:border-gold active:scale-[0.88]',
						share > 0
							? valid
								? CANONICAL_QUORUM[i] === 2
									? 'border-gold bg-gold [background-image:linear-gradient(135deg,#fff2,transparent_42%,#0002)]'
									: 'border-bone bg-bone [background-image:linear-gradient(135deg,#fff2,transparent_42%,#0002)]'
								: 'border-coral bg-coral [background-image:linear-gradient(135deg,#fff2,transparent_42%,#0002)]'
							: 'border-pin-idle bg-basalt'
					)}
				></button>
			{/each}
		</div>
	</div>

	<span class="sr-only" id="quorum-hint">{m.quorum.hint}</span>

	<div
		bind:this={controlsEl}
		class="rta-quorum-actions relative mt-1.5 flex flex-wrap items-center justify-center gap-x-4 gap-y-2 max-[62rem]:flex-col max-[48rem]:flex-row max-[48rem]:gap-x-3.5 max-[48rem]:gap-y-2 max-[23rem]:flex-col"
	>
		<span
			role="status"
			class={cn('text-[0.86rem] tabular-nums', valid ? 'text-silver' : 'text-coral-soft')}
		>
			{valid ? m.quorum.ok(onlineCount) : m.quorum.unmet(onlineCount)}
		</span>
		<Button
			variant="micro"
			onclick={onStepFaultOrReset}
			class="min-h-[38px] bg-transparent font-sans"
		>
			{atDefault ? m.quorum.drop : m.quorum.reset}
		</Button>
	</div>
</aside>
