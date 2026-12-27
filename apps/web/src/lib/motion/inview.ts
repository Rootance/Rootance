import type { Attachment } from 'svelte/attachments'

/**
 * Flags an element with `data-inview` so CSS can play its entrance once.
 * Without JavaScript the attribute is never set, and the element keeps its final state.
 *
 * The trigger is a line `inset` percent above the viewport's bottom edge, not a visible ratio:
 * an element taller than a short viewport could never reach a ratio and would stay hidden.
 */
export function inView(onEnter?: () => void, inset = 20): Attachment<HTMLElement> {
	return (node) => {
		if (!('IntersectionObserver' in window)) return
		node.dataset.inview = 'false'
		const observer = new IntersectionObserver(
			(entries) => {
				// A fast scroll can batch "outside" and "inside" records into one callback.
				if (!entries.some((entry) => entry.isIntersecting)) return
				node.dataset.inview = 'true'
				observer.disconnect()
				onEnter?.()
			},
			{ rootMargin: `0px 0px -${inset}% 0px` }
		)
		observer.observe(node)
		return () => observer.disconnect()
	}
}
