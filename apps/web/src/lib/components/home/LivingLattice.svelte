<script lang="ts">
	import { browser } from '$app/environment'
	import {
		attachLatticeRenderer,
		type LatticeInMsg,
		type LatticeOutMsg
	} from '$lib/lattice/renderer'
	import type { ShareKind } from '$lib/lattice/quorum'
	import { getMotion } from '$lib/motion'

	interface Props {
		heroEl: HTMLElement | null
		stageEl: HTMLElement | null
		copyEl: HTMLElement | null
		gridEl: HTMLElement | null
		controlsEl: HTMLElement | null
		quorumState: readonly ShareKind[]
		valid: boolean
		onImpact?: (msg: { type: 'arrive' | 'seal'; index: number }) => void
	}

	let { heroEl, stageEl, copyEl, gridEl, controlsEl, quorumState, valid, onImpact }: Props =
		$props()

	const motion = getMotion()

	let hostEl = $state<HTMLDivElement | null>(null)
	let send = $state<((msg: LatticeInMsg) => void) | null>(null)
	let visible = $state(true)
	let hidden = $state(false)

	const animate = $derived(visible && !hidden && motion.enabled)

	// Push reactive state updates into the active worker or inline renderer.
	$effect(() => {
		if (!send) return
		send({
			type: 'state',
			state: quorumState.map(Boolean),
			valid,
			animate
		})
	})

	// Mount canvas renderer (OffscreenCanvas worker with main-thread fallback)
	// and cleanly tear down worker/observers on unmount or navigation.
	$effect(() => {
		if (!browser || !hostEl || !heroEl || !stageEl || !copyEl || !gridEl || !controlsEl) return

		const host = hostEl
		const hero = heroEl
		const stage = stageEl
		const copy = copyEl
		const grid = gridEl
		const controls = controlsEl

		let disposed = false
		let worker: Worker | null = null
		let activeSend: ((msg: LatticeInMsg) => void) | null = null

		const canvasClass =
			'pointer-events-none absolute top-0 right-[max(0px,50%-880px)] -z-10 h-full w-[min(62%,1000px)] max-[48rem]:top-auto max-[48rem]:right-0 max-[48rem]:bottom-0 max-[48rem]:h-[min(100%,460px)] max-[48rem]:w-full'

		let canvas = document.createElement('canvas')
		canvas.className = canvasClass
		canvas.setAttribute('aria-hidden', 'true')
		host.replaceChildren(canvas)

		const tempo = parseFloat(getComputedStyle(hero).getPropertyValue('--motion-tempo')) || 0.75

		const emitLayout = () => {
			if (!activeSend) return
			const box = canvas.getBoundingClientRect()
			const q = grid.getBoundingClientRect()
			const text = copy.getBoundingClientRect()
			const stacked = text.bottom <= q.top
			activeSend({
				type: 'layout',
				width: box.width,
				height: box.height,
				size: q.width,
				cx: q.left - box.left + q.width / 2,
				cy: q.top - box.top + q.height / 2,
				left: stacked ? 0 : Math.max(0, text.right - box.left),
				top: stacked ? Math.max(0, text.bottom - box.top) : 0,
				bottom: controls.getBoundingClientRect().top - box.top,
				dpr: Math.min(window.devicePixelRatio || 1, 2),
				tempo
			})
		}

		const handleOut = (msg: LatticeOutMsg) => {
			if (disposed) return
			if (msg.type === 'arrive' || msg.type === 'seal') {
				onImpact?.(msg)
			}
		}

		const activate = (post: (msg: LatticeInMsg) => void) => {
			if (disposed) return
			activeSend = post
			send = post
			emitLayout()
			post({
				type: 'state',
				state: quorumState.map(Boolean),
				valid,
				animate
			})
		}

		const startInline = () => {
			if (disposed) return
			// A canvas transferred to OffscreenCanvas cannot be reused on the main thread.
			const replacement = document.createElement('canvas')
			replacement.className = canvasClass
			replacement.setAttribute('aria-hidden', 'true')
			canvas.replaceWith(replacement)
			canvas = replacement
			activate(attachLatticeRenderer(canvas, handleOut))
		}

		if (
			typeof Worker !== 'undefined' &&
			'transferControlToOffscreen' in HTMLCanvasElement.prototype
		) {
			try {
				worker = new Worker(new URL('../../lattice/worker.ts', import.meta.url), {
					type: 'module'
				})
				worker.onerror = () => {
					worker?.terminate()
					worker = null
					startInline()
				}
				const surface = canvas.transferControlToOffscreen()
				worker.onmessage = ({ data }: MessageEvent<LatticeOutMsg>) => {
					if (data.type === 'ready' && worker) {
						activate((msg) => worker?.postMessage(msg))
					} else {
						handleOut(data)
					}
				}
				worker.postMessage({ type: 'init', canvas: surface }, [surface])
			} catch {
				worker?.terminate()
				worker = null
				startInline()
			}
		} else {
			startInline()
		}

		const resizeObserver = new ResizeObserver(emitLayout)
		for (const el of [hero, stage, copy, grid, controls]) {
			resizeObserver.observe(el)
		}

		let intersectionObserver: IntersectionObserver | null = null
		if ('IntersectionObserver' in window) {
			intersectionObserver = new IntersectionObserver(([entry]) => {
				visible = entry.isIntersecting
			})
			intersectionObserver.observe(stage)
		}

		const onVisibility = () => {
			hidden = document.hidden
		}
		hidden = document.hidden
		document.addEventListener('visibilitychange', onVisibility)

		const sendPoint = (event: MouseEvent | PointerEvent, type: 'pointer' | 'pulse') => {
			if (!activeSend || !animate || !valid) return
			const box = canvas.getBoundingClientRect()
			activeSend({ type, x: event.clientX - box.left, y: event.clientY - box.top })
		}

		const onPointerMove = (event: PointerEvent) => {
			if (event.pointerType !== 'touch') sendPoint(event, 'pointer')
		}
		const onPointerLeave = () => activeSend?.({ type: 'pointer', x: null })
		const onHeroClick = (event: MouseEvent) => {
			const target = event.target as HTMLElement | null
			if (
				target?.closest('.rta-hero-copy, .rta-quorum-actions, a, button') ||
				!window.getSelection()?.isCollapsed
			) {
				return
			}
			sendPoint(event, 'pulse')
		}

		hero.addEventListener('pointermove', onPointerMove, { passive: true })
		hero.addEventListener('pointerleave', onPointerLeave)
		hero.addEventListener('click', onHeroClick)

		return () => {
			disposed = true
			activeSend?.({ type: 'dispose' })
			worker?.terminate()
			worker = null
			activeSend = null
			send = null
			resizeObserver.disconnect()
			intersectionObserver?.disconnect()
			document.removeEventListener('visibilitychange', onVisibility)
			hero.removeEventListener('pointermove', onPointerMove)
			hero.removeEventListener('pointerleave', onPointerLeave)
			hero.removeEventListener('click', onHeroClick)
		}
	})
</script>

<div bind:this={hostEl} class="contents"></div>
