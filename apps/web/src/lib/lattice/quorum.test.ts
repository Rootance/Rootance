import { describe, expect, it } from 'vitest'
import {
	CANONICAL_QUORUM,
	countOnlineShares,
	isCanonicalQuorum,
	isQuorumValid,
	isTailBridgeActive,
	stepQuorumFaultOrReset,
	toggleQuorumShare
} from './quorum'

describe('Quorum Q threshold state', () => {
	it('starts at 11/16 online with bridge active', () => {
		expect(countOnlineShares(CANONICAL_QUORUM)).toBe(11)
		expect(isQuorumValid(CANONICAL_QUORUM)).toBe(true)
		expect(isCanonicalQuorum(CANONICAL_QUORUM)).toBe(true)
		expect(isTailBridgeActive(CANONICAL_QUORUM)).toBe(true)
	})

	it('halts signing when dropping one share below 11/16 and resets back', () => {
		const faulted = stepQuorumFaultOrReset(CANONICAL_QUORUM)
		expect(countOnlineShares(faulted)).toBe(10)
		expect(isQuorumValid(faulted)).toBe(false)
		expect(isCanonicalQuorum(faulted)).toBe(false)

		const reset = stepQuorumFaultOrReset(faulted)
		expect(isCanonicalQuorum(reset)).toBe(true)
		expect(isQuorumValid(reset)).toBe(true)
	})

	it('preserves gold tail share kind when toggled off and back on', () => {
		const off = toggleQuorumShare(CANONICAL_QUORUM, 10)
		expect(off[10]).toBe(0)
		expect(isTailBridgeActive(off)).toBe(false)

		const on = toggleQuorumShare(off, 10)
		expect(on[10]).toBe(2)
		expect(isTailBridgeActive(on)).toBe(true)
	})
})
