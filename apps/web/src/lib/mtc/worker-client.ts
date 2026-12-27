import {
	createTrackBMtcCsr,
	generateEphemeralAccountKey,
	generateEphemeralMtcLeafKey,
	signAcmeJwsMlDsa65,
	signAcmeRevokeJwsMlDsa44,
	type EphemeralAccountKey,
	type EphemeralLeafKey
} from './acme'
import { bytesToBase64Url, hexToBytes } from './bytes'
import { verifySubtreeConsistencyProof } from './merkle'
import type {
	ConsistencyVerificationResult,
	MtcCosignersStatus,
	MtcVerificationReport,
	ParsedC2spCheckpoint,
	VerifiedC2spSignature
} from './types'
import { verifySandboxMtc, type SandboxVerifyInput } from './evidence'
import { verifyC2spCheckpointText } from './verify'
import type { MtcWorkerRequest, MtcWorkerResponse } from './worker'

export interface AcmeKeyInitSummary {
	sessionId: string
	accountJwk: EphemeralAccountKey['jwk']
	accountPubPreview: string
	leafPubPreview: string
	accountKeyBytes: number
	leafKeyBytes: number
}

export interface AcmeCsrBuildSummary {
	csrB64Url: string
	csrPem: string
	csrBytes: number
}

export interface CheckpointVerifyResult {
	parsed: ParsedC2spCheckpoint
	signatures: VerifiedC2spSignature[]
	quorumMet: boolean
	caVerified: boolean
	verifiedMirrorOrgs: string[]
}

let workerInstance: Worker | null = null
let workerFailed = false
let nextReqId = 1
const pending = new Map<
	number,
	{ resolve: (value: unknown) => void; reject: (reason: unknown) => void }
>()
const fallbackSessions = new Map<
	string,
	{ accountKey: EphemeralAccountKey; leafKey: EphemeralLeafKey }
>()

function getWorker(): Worker | null {
	if (workerFailed || typeof window === 'undefined' || typeof Worker === 'undefined') {
		return null
	}
	if (!workerInstance) {
		try {
			workerInstance = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' })
			workerInstance.addEventListener('message', (event: MessageEvent<MtcWorkerResponse>) => {
				const msg = event.data
				const entry = pending.get(msg.id)
				if (!entry) return
				pending.delete(msg.id)
				if (msg.ok) entry.resolve(msg.data)
				else entry.reject(new Error(msg.error))
			})
			workerInstance.addEventListener('error', () => {
				workerFailed = true
				for (const [, entry] of pending) {
					entry.reject(new Error('MTC_WORKER_ERROR'))
				}
				pending.clear()
				workerInstance = null
			})
		} catch {
			workerFailed = true
			return null
		}
	}
	return workerInstance
}

function callWorker<T>(payload: Record<string, unknown>): Promise<T> {
	const w = getWorker()
	if (!w) {
		return Promise.reject(new Error('WORKER_UNAVAILABLE'))
	}
	const id = nextReqId++
	return new Promise<T>((resolve, reject) => {
		pending.set(id, {
			resolve: resolve as (v: unknown) => void,
			reject
		})
		try {
			w.postMessage({ ...payload, id } as MtcWorkerRequest)
		} catch (err) {
			pending.delete(id)
			reject(err)
		}
	})
}

export async function verifyMtcInWorker(input: SandboxVerifyInput): Promise<MtcVerificationReport> {
	try {
		return await callWorker<MtcVerificationReport>({ type: 'verify-mtc', input })
	} catch {
		return verifySandboxMtc(input)
	}
}

export async function verifyCheckpointInWorker(
	checkpointText: string,
	cosigners: MtcCosignersStatus
): Promise<CheckpointVerifyResult> {
	try {
		return await callWorker<CheckpointVerifyResult>({
			type: 'verify-checkpoint',
			checkpointText,
			cosigners
		})
	} catch {
		return verifyC2spCheckpointText(checkpointText, cosigners)
	}
}

export async function verifyConsistencyInWorker(params: {
	treeSize: number
	start: number
	end: number
	nodeHashHex: string
	rootHashHex: string
	proofBytes: Uint8Array
}): Promise<ConsistencyVerificationResult> {
	try {
		return await callWorker<ConsistencyVerificationResult>({
			type: 'verify-consistency',
			...params
		})
	} catch {
		return verifySubtreeConsistencyProof(
			BigInt(params.treeSize),
			BigInt(params.start),
			BigInt(params.end),
			hexToBytes(params.nodeHashHex),
			hexToBytes(params.rootHashHex),
			params.proofBytes
		)
	}
}

export async function initEphemeralAcmeKeysInWorker(): Promise<AcmeKeyInitSummary> {
	try {
		return await callWorker<AcmeKeyInitSummary>({ type: 'acme-init-keys' })
	} catch {
		const sessionId = crypto.randomUUID()
		const accountKey = generateEphemeralAccountKey()
		const leafKey = generateEphemeralMtcLeafKey()
		fallbackSessions.set(sessionId, { accountKey, leafKey })
		return {
			sessionId,
			accountJwk: accountKey.jwk,
			accountPubPreview: `${bytesToBase64Url(accountKey.publicKey).slice(0, 18)}…`,
			leafPubPreview: `${bytesToBase64Url(leafKey.publicKey).slice(0, 18)}…`,
			accountKeyBytes: accountKey.publicKey.length,
			leafKeyBytes: leafKey.publicKey.length
		}
	}
}

export async function signAccountJwsInWorker(params: {
	sessionId: string
	kid?: string
	nonce: string
	url: string
	payload: Record<string, unknown> | null
}): Promise<string> {
	try {
		return await callWorker<string>({ type: 'acme-sign-account-jws', ...params })
	} catch {
		const sess = fallbackSessions.get(params.sessionId)
		if (!sess) throw new Error('EPHEMERAL_SESSION_EXPIRED')
		return signAcmeJwsMlDsa65({
			secretKey: sess.accountKey.secretKey,
			jwk: params.kid ? undefined : sess.accountKey.jwk,
			kid: params.kid,
			nonce: params.nonce,
			url: params.url,
			payload: params.payload
		})
	}
}

export async function buildTrackBCsrInWorker(params: {
	sessionId: string
	uriSan: string
}): Promise<AcmeCsrBuildSummary> {
	try {
		return await callWorker<AcmeCsrBuildSummary>({ type: 'acme-build-csr', ...params })
	} catch {
		const sess = fallbackSessions.get(params.sessionId)
		if (!sess) throw new Error('EPHEMERAL_SESSION_EXPIRED')
		const csr = createTrackBMtcCsr({ leafKey: sess.leafKey, uriSan: params.uriSan })
		return {
			csrB64Url: csr.csrB64Url,
			csrPem: csr.csrPem,
			csrBytes: csr.csrDer.length
		}
	}
}

export async function signLeafRevokeJwsInWorker(params: {
	sessionId: string
	nonce: string
	url: string
	certDer: Uint8Array
	reason: number
}): Promise<string> {
	try {
		return await callWorker<string>({ type: 'acme-sign-revoke-leaf-jws', ...params })
	} catch {
		const sess = fallbackSessions.get(params.sessionId)
		if (!sess) throw new Error('EPHEMERAL_SESSION_EXPIRED')
		return signAcmeRevokeJwsMlDsa44({
			leafKey: sess.leafKey,
			nonce: params.nonce,
			url: params.url,
			certDer: params.certDer,
			reason: params.reason
		})
	}
}
