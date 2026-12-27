import { bytesEqual, bytesToHex, concatBytes, hexToBytes } from './bytes'
import type { ConsistencyStepTrace, ConsistencyVerificationResult } from './types'

export const EMPTY_TREE_SHA256_HEX =
	'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
export const EMPTY_TREE_SHA256 = hexToBytes(EMPTY_TREE_SHA256_HEX)

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
	const copy = new Uint8Array(data.byteLength)
	copy.set(data)
	const digest = await globalThis.crypto.subtle.digest('SHA-256', copy)
	return new Uint8Array(digest)
}

export async function mtcLeafHash(entryBytes: Uint8Array): Promise<Uint8Array> {
	return sha256(concatBytes(new Uint8Array([0x00]), entryBytes))
}

export async function mtcNodeHash(left: Uint8Array, right: Uint8Array): Promise<Uint8Array> {
	const buf = new Uint8Array(65)
	buf[0] = 0x01
	buf.set(left, 1)
	buf.set(right, 33)
	return sha256(buf)
}

function nextPowerOfTwo(n: bigint): bigint {
	if (n <= 1n) return 1n
	let p = 1n
	while (p < n) p <<= 1n
	return p
}

export function isValidSubtree(start: bigint, end: bigint): boolean {
	if (start > end) return false
	const size = end - start
	if (size <= 1n) return true
	const ceil = nextPowerOfTwo(size)
	return (start & (ceil - 1n)) === 0n
}

export function isValidSubtreeInTree(start: bigint, end: bigint, treeSize: bigint): boolean {
	return end <= treeSize && isValidSubtree(start, end)
}

export interface EvaluatedInclusionProof {
	subtreeHash: Uint8Array
	steps: Array<{ level: number; side: 'left' | 'right'; siblingHex: string }>
}

/**
 * Evaluates a concatenated 32-byte-hash `inclusionProof` for leaf `index` inside aligned
 * subtree `[start, end)` per `draft-ietf-plants-merkle-tree-certs-09` §4.3.2.
 */
export async function evaluateSubtreeInclusionProof(
	start: bigint,
	end: bigint,
	index: bigint,
	entryHash: Uint8Array,
	inclusionProof: Uint8Array
): Promise<EvaluatedInclusionProof> {
	if (!isValidSubtree(start, end)) {
		throw new Error(`INVALID_SUBTREE_BOUNDS: [${start}, ${end})`)
	}
	if (index < start || index >= end) {
		throw new Error(`INDEX_OUT_OF_SUBTREE_RANGE: ${index} not in [${start}, ${end})`)
	}
	if (inclusionProof.length % 32 !== 0) {
		throw new Error(`INVALID_INCLUSION_PROOF_LEN: ${inclusionProof.length}`)
	}

	let fn = index - start
	let sn = end - start - 1n
	let r = entryHash
	const steps: Array<{ level: number; side: 'left' | 'right'; siblingHex: string }> = []
	const count = inclusionProof.length / 32

	for (let i = 0; i < count; i += 1) {
		if (sn === 0n) {
			throw new Error('EXTRA_HASH_IN_SUBTREE_INCLUSION_PROOF')
		}
		const p = inclusionProof.subarray(i * 32, (i + 1) * 32)
		if ((fn & 1n) === 1n || fn === sn) {
			steps.push({ level: i, side: 'left', siblingHex: bytesToHex(p) })
			r = await mtcNodeHash(p, r)
			while ((fn & 1n) === 0n) {
				fn >>= 1n
				sn >>= 1n
			}
		} else {
			steps.push({ level: i, side: 'right', siblingHex: bytesToHex(p) })
			r = await mtcNodeHash(r, p)
		}
		fn >>= 1n
		sn >>= 1n
	}

	if (sn !== 0n) {
		throw new Error('TRUNCATED_SUBTREE_INCLUSION_PROOF')
	}
	return { subtreeHash: r, steps }
}

/**
 * Verifies an RFC 9162 / PLANTS §4.4.3 subtree consistency proof proving `[start, end)` with
 * `nodeHash` is consistent with `[0, treeSize)` having `rootHash`.
 */
export async function verifySubtreeConsistencyProof(
	treeSize: bigint,
	start: bigint,
	end: bigint,
	nodeHash: Uint8Array,
	rootHash: Uint8Array,
	consistencyProof: Uint8Array
): Promise<ConsistencyVerificationResult> {
	const oldNum = Number(end)
	const newNum = Number(treeSize)
	const fail = (error: string): ConsistencyVerificationResult => ({
		valid: false,
		oldSize: oldNum,
		newSize: newNum,
		proofHashCount: Math.floor(consistencyProof.length / 32),
		computedOldRootHex: null,
		computedNewRootHex: null,
		error,
		steps: []
	})

	if (!isValidSubtreeInTree(start, end, treeSize)) {
		return fail(`INVALID_CONSISTENCY_SUBTREE: [${start}, ${end}) in tree_size=${treeSize}`)
	}
	if (consistencyProof.length % 32 !== 0) {
		return fail(`INVALID_CONSISTENCY_PROOF_LEN: ${consistencyProof.length}`)
	}
	if (start === end) {
		if (consistencyProof.length !== 0) return fail('NON_EMPTY_PROOF_FOR_EMPTY_SUBTREE')
		if (!bytesEqual(nodeHash, EMPTY_TREE_SHA256)) return fail('INVALID_EMPTY_SUBTREE_HASH')
		return {
			valid: true,
			oldSize: oldNum,
			newSize: newNum,
			proofHashCount: 0,
			computedOldRootHex: EMPTY_TREE_SHA256_HEX,
			computedNewRootHex: bytesToHex(rootHash),
			error: null,
			steps: []
		}
	}

	let fn = start
	let sn = end - 1n
	let tn = treeSize - 1n

	if (sn === tn) {
		while (fn !== sn) {
			fn >>= 1n
			sn >>= 1n
			tn >>= 1n
		}
	} else {
		while (fn !== sn && (sn & 1n) === 1n) {
			fn >>= 1n
			sn >>= 1n
			tn >>= 1n
		}
	}

	const count = consistencyProof.length / 32
	let cursor = 0
	const steps: ConsistencyStepTrace[] = []
	let fr: Uint8Array
	let sr: Uint8Array

	if (fn === sn) {
		fr = nodeHash
		sr = nodeHash
	} else {
		if (count === 0) return fail('EMPTY_CONSISTENCY_PROOF_FOR_PARTIAL_SUBTREE')
		const first = consistencyProof.subarray(0, 32)
		cursor = 1
		fr = first
		sr = first
		steps.push({ index: 0, siblingHex: bytesToHex(first), op: 'init' })
	}

	while (cursor < count) {
		if (tn === 0n) return fail('EXTRA_HASH_IN_SUBTREE_CONSISTENCY_PROOF')
		const c = consistencyProof.subarray(cursor * 32, (cursor + 1) * 32)
		if ((sn & 1n) === 1n || sn === tn) {
			if (fn < sn) {
				fr = await mtcNodeHash(c, fr)
			}
			sr = await mtcNodeHash(c, sr)
			steps.push({ index: cursor, siblingHex: bytesToHex(c), op: 'left' })
			while ((sn & 1n) === 0n) {
				fn >>= 1n
				sn >>= 1n
				tn >>= 1n
			}
		} else {
			sr = await mtcNodeHash(sr, c)
			steps.push({ index: cursor, siblingHex: bytesToHex(c), op: 'right' })
		}
		fn >>= 1n
		sn >>= 1n
		tn >>= 1n
		cursor += 1
	}

	const oldHex = bytesToHex(fr)
	const newHex = bytesToHex(sr)
	const valid = tn === 0n && bytesEqual(fr, nodeHash) && bytesEqual(sr, rootHash)
	return {
		valid,
		oldSize: oldNum,
		newSize: newNum,
		proofHashCount: count,
		computedOldRootHex: oldHex,
		computedNewRootHex: newHex,
		error: valid ? null : 'SUBTREE_CONSISTENCY_PROOF_MISMATCH',
		steps
	}
}
