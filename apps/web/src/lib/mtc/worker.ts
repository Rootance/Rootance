/// <reference lib="webworker" />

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
import { verifySandboxMtc, type SandboxVerifyInput } from './evidence'
import { verifyC2spCheckpointText } from './verify'
import type { MtcCosignersStatus } from './types'

export type MtcWorkerRequest =
	| { id: number; type: 'verify-mtc'; input: SandboxVerifyInput }
	| {
			id: number
			type: 'verify-checkpoint'
			checkpointText: string
			cosigners: MtcCosignersStatus
	  }
	| {
			id: number
			type: 'verify-consistency'
			treeSize: number
			start: number
			end: number
			nodeHashHex: string
			rootHashHex: string
			proofBytes: Uint8Array
	  }
	| { id: number; type: 'acme-init-keys' }
	| {
			id: number
			type: 'acme-sign-account-jws'
			sessionId: string
			kid?: string
			nonce: string
			url: string
			payload: Record<string, unknown> | null
	  }
	| {
			id: number
			type: 'acme-build-csr'
			sessionId: string
			uriSan: string
	  }
	| {
			id: number
			type: 'acme-sign-revoke-leaf-jws'
			sessionId: string
			nonce: string
			url: string
			certDer: Uint8Array
			reason: number
	  }

export type MtcWorkerResponse =
	{ id: number; ok: true; data: unknown } | { id: number; ok: false; error: string }

interface EphemeralSession {
	accountKey: EphemeralAccountKey
	leafKey: EphemeralLeafKey
}

// Ephemeral browser-memory keypairs never cross back over postMessage.
const sessions = new Map<string, EphemeralSession>()

self.addEventListener('message', async (event: MessageEvent<MtcWorkerRequest>) => {
	const req = event.data
	try {
		switch (req.type) {
			case 'verify-mtc': {
				const report = await verifySandboxMtc(req.input)
				self.postMessage({ id: req.id, ok: true, data: report } satisfies MtcWorkerResponse)
				break
			}
			case 'verify-checkpoint': {
				const res = await verifyC2spCheckpointText(req.checkpointText, req.cosigners)
				self.postMessage({ id: req.id, ok: true, data: res } satisfies MtcWorkerResponse)
				break
			}
			case 'verify-consistency': {
				const res = await verifySubtreeConsistencyProof(
					BigInt(req.treeSize),
					BigInt(req.start),
					BigInt(req.end),
					hexToBytes(req.nodeHashHex),
					hexToBytes(req.rootHashHex),
					req.proofBytes
				)
				self.postMessage({ id: req.id, ok: true, data: res } satisfies MtcWorkerResponse)
				break
			}
			case 'acme-init-keys': {
				const sessionId = crypto.randomUUID()
				const accountKey = generateEphemeralAccountKey()
				const leafKey = generateEphemeralMtcLeafKey()
				sessions.set(sessionId, { accountKey, leafKey })
				// Keep memory bounded to recent sessions.
				if (sessions.size > 8) {
					const oldest = sessions.keys().next().value
					if (oldest) sessions.delete(oldest)
				}
				self.postMessage({
					id: req.id,
					ok: true,
					data: {
						sessionId,
						accountJwk: accountKey.jwk,
						accountPubPreview: `${bytesToBase64Url(accountKey.publicKey).slice(0, 18)}…`,
						leafPubPreview: `${bytesToBase64Url(leafKey.publicKey).slice(0, 18)}…`,
						accountKeyBytes: accountKey.publicKey.length,
						leafKeyBytes: leafKey.publicKey.length
					}
				} satisfies MtcWorkerResponse)
				break
			}
			case 'acme-sign-account-jws': {
				const sess = sessions.get(req.sessionId)
				if (!sess) throw new Error('EPHEMERAL_SESSION_EXPIRED')
				const jws = signAcmeJwsMlDsa65({
					secretKey: sess.accountKey.secretKey,
					jwk: req.kid ? undefined : sess.accountKey.jwk,
					kid: req.kid,
					nonce: req.nonce,
					url: req.url,
					payload: req.payload
				})
				self.postMessage({ id: req.id, ok: true, data: jws } satisfies MtcWorkerResponse)
				break
			}
			case 'acme-build-csr': {
				const sess = sessions.get(req.sessionId)
				if (!sess) throw new Error('EPHEMERAL_SESSION_EXPIRED')
				const csr = createTrackBMtcCsr({
					leafKey: sess.leafKey,
					uriSan: req.uriSan
				})
				self.postMessage({
					id: req.id,
					ok: true,
					data: {
						csrB64Url: csr.csrB64Url,
						csrPem: csr.csrPem,
						csrBytes: csr.csrDer.length
					}
				} satisfies MtcWorkerResponse)
				break
			}
			case 'acme-sign-revoke-leaf-jws': {
				const sess = sessions.get(req.sessionId)
				if (!sess) throw new Error('EPHEMERAL_SESSION_EXPIRED')
				const jws = signAcmeRevokeJwsMlDsa44({
					leafKey: sess.leafKey,
					nonce: req.nonce,
					url: req.url,
					certDer: req.certDer,
					reason: req.reason
				})
				self.postMessage({ id: req.id, ok: true, data: jws } satisfies MtcWorkerResponse)
				break
			}
		}
	} catch (err) {
		self.postMessage({
			id: req.id,
			ok: false,
			error: err instanceof Error ? err.message : String(err)
		} satisfies MtcWorkerResponse)
	}
})
