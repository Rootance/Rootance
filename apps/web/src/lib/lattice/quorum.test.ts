import { describe, expect, it } from 'vitest'
import {
	CANONICAL_QUORUM,
	countOnlineShares,
	isCanonicalQuorum,
	isQuorumValid,
	isTailBridgeActive,
	PEN_ORDER,
	stepQuorumFaultOrReset,
	toggleQuorumShare
} from './quorum'

describe('Quorum R threshold state', () => {
	it('starts at 11/16 online with bridge active', () => {
		expect(countOnlineShares(CANONICAL_QUORUM)).toBe(11)
		expect(isQuorumValid(CANONICAL_QUORUM)).toBe(true)
		expect(isCanonicalQuorum(CANONICAL_QUORUM)).toBe(true)
		expect(isTailBridgeActive(CANONICAL_QUORUM)).toBe(true)
	})

	it('draws an R from nine silver shares and a two-share gold leg', () => {
		const rows = [0, 4, 8, 12].map((i) => CANONICAL_QUORUM.slice(i, i + 4).join(''))
		expect(rows).toEqual(['1111', '1001', '1120', '1002'])
		expect([...PEN_ORDER].sort((a, b) => a - b)).toEqual(CANONICAL_QUORUM.map((_, i) => i))
		expect(PEN_ORDER.slice(-2)).toEqual([10, 15])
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

	it('preserves the gold leg share kind when toggled off and back on', () => {
		const off = toggleQuorumShare(CANONICAL_QUORUM, 10)
		expect(off[10]).toBe(0)
		expect(isTailBridgeActive(off)).toBe(false)

		const on = toggleQuorumShare(off, 10)
		expect(on[10]).toBe(2)
		expect(isTailBridgeActive(on)).toBe(true)
	})
})
