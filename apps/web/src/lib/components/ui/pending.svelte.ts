export const SPINNER_DELAY_MS = 120

export function delayedPending(loading: () => boolean): { readonly current: boolean } {
	let shown = $state(false)

	$effect(() => {
		if (!loading()) {
			shown = false
			return
		}
		const reveal = setTimeout(() => {
			shown = true
		}, SPINNER_DELAY_MS)
		return () => clearTimeout(reveal)
	})

	return {
		get current() {
			return shown
		}
	}
}
