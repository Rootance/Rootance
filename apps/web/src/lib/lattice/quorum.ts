/**
 * Canonical 4x4 Rootance Quorum R lattice (11-of-16 threshold).
 * 0 = offline/hollow fault slot, 1 = active silver share, 2 = active gold share (the leg of the R).
 */
export type ShareKind = 0 | 1 | 2

export const CANONICAL_QUORUM: readonly ShareKind[] = [
	1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 2, 0, 1, 0, 0, 2
] as const

/**
 * Order in which shares report in: up the stem, around the bowl, across the bar,
 * then any spare nodes, and the two gold shares last so the leg seals the R.
 */
export const PEN_ORDER: readonly number[] = [
	12, 8, 4, 0, 1, 2, 3, 7, 9, 5, 6, 11, 13, 14, 10, 15
] as const

export const QUORUM_THRESHOLD = 11

export function countOnlineShares(state: readonly ShareKind[]): number {
	return state.reduce<number>((sum, share) => sum + (share > 0 ? 1 : 0), 0)
}

export function isQuorumValid(state: readonly ShareKind[]): boolean {
	return countOnlineShares(state) >= QUORUM_THRESHOLD
}

export function isCanonicalQuorum(state: readonly ShareKind[]): boolean {
	return (
		state.length === CANONICAL_QUORUM.length && state.every((v, i) => v === CANONICAL_QUORUM[i])
	)
}

export function isTailBridgeActive(state: readonly ShareKind[]): boolean {
	return Boolean(state[10] && state[15])
}

export function toggleQuorumShare(state: readonly ShareKind[], index: number): ShareKind[] {
	const next = [...state]
	next[index] = next[index] ? 0 : CANONICAL_QUORUM[index] || 1
	return next
}

export function stepQuorumFaultOrReset(state: readonly ShareKind[]): ShareKind[] {
	const next = [...CANONICAL_QUORUM]
	if (isCanonicalQuorum(state)) {
		next[0] = 0
	}
	return next
}
