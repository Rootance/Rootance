import { browser } from '$app/environment'
import { getContext, setContext } from 'svelte'

const MOTION_KEY = Symbol('rta-motion')
export const MOTION_STORAGE_KEY = 'rta_motion'

export type MotionPreference = 'on' | 'off' | null

function readSavedPreference(): MotionPreference {
	if (!browser) return null
	try {
		const raw = window.localStorage.getItem(MOTION_STORAGE_KEY)
		return raw === 'on' || raw === 'off' ? raw : null
	} catch {
		return null
	}
}

/**
 * Request-scoped motion preference (WCAG 2.2.2).
 * Follows `prefers-reduced-motion` until the visitor explicitly toggles it.
 */
export class MotionState {
	preference = $state<MotionPreference>(null)
	reducedSystem = $state(false)

	constructor() {
		if (browser) {
			this.preference = readSavedPreference()
			this.reducedSystem = window.matchMedia('(prefers-reduced-motion: reduce)').matches
		}
	}

	get enabled(): boolean {
		if (this.preference !== null) return this.preference === 'on'
		return !this.reducedSystem
	}

	toggle() {
		const next: 'on' | 'off' = this.enabled ? 'off' : 'on'
		this.preference = next
		if (!browser) return
		try {
			window.localStorage.setItem(MOTION_STORAGE_KEY, next)
		} catch {
			// session only
		}
	}

	syncSystem(reduced: boolean) {
		this.reducedSystem = reduced
	}
}

export function setMotion(): MotionState {
	return setContext(MOTION_KEY, new MotionState())
}

export function getMotion(): MotionState {
	const motion = getContext<MotionState | undefined>(MOTION_KEY)
	if (!motion) throw new Error('getMotion() called outside of root +layout.svelte')
	return motion
}
