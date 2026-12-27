import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { bytesToBase64Url, toPem, utf8Encode } from './bytes'
import { buildMlDsa44CsrDer } from './der'

export interface EphemeralAccountKey {
	alg: 'ML-DSA-65'
	publicKey: Uint8Array
	secretKey: Uint8Array
	jwk: {
		kty: 'AKP'
		alg: 'ML-DSA-65'
		pub: string
	}
}

export interface EphemeralLeafKey {
	alg: 'ML-DSA-44'
	publicKey: Uint8Array
	secretKey: Uint8Array
	jwk: {
		kty: 'AKP'
		alg: 'ML-DSA-44'
		pub: string
	}
}

export function generateEphemeralAccountKey(): EphemeralAccountKey {
	const { publicKey, secretKey } = ml_dsa65.keygen()
	return {
		alg: 'ML-DSA-65',
		publicKey,
		secretKey,
		jwk: {
			kty: 'AKP',
			alg: 'ML-DSA-65',
			pub: bytesToBase64Url(publicKey)
		}
	}
}

export function generateEphemeralMtcLeafKey(): EphemeralLeafKey {
	const { publicKey, secretKey } = ml_dsa44.keygen()
	return {
		alg: 'ML-DSA-44',
		publicKey,
		secretKey,
		jwk: {
			kty: 'AKP',
			alg: 'ML-DSA-44',
			pub: bytesToBase64Url(publicKey)
		}
	}
}

export function signAcmeJwsMlDsa65(params: {
	secretKey: Uint8Array
	jwk?: EphemeralAccountKey['jwk']
	kid?: string
	nonce: string
	url: string
	payload: Record<string, unknown> | null
}): string {
	const protectedHeader: Record<string, unknown> = {
		alg: 'ML-DSA-65',
		nonce: params.nonce,
		url: params.url
	}
	if (params.kid) {
		protectedHeader.kid = params.kid
	} else if (params.jwk) {
		protectedHeader.jwk = params.jwk
	} else {
		throw new Error('ACME_JWS_REQUIRES_KID_OR_JWK')
	}

	const protB64 = bytesToBase64Url(utf8Encode(JSON.stringify(protectedHeader)))
	const payB64 =
		params.payload === null ? '' : bytesToBase64Url(utf8Encode(JSON.stringify(params.payload)))
	const signingInput = utf8Encode(`${protB64}.${payB64}`)
	const sig = ml_dsa65.sign(signingInput, params.secretKey)

	return JSON.stringify({
		protected: protB64,
		payload: payB64,
		signature: bytesToBase64Url(sig)
	})
}

export function signAcmeRevokeJwsMlDsa44(params: {
	leafKey: EphemeralLeafKey
	nonce: string
	url: string
	certDer: Uint8Array
	reason: number
}): string {
	const protectedHeader = {
		alg: 'ML-DSA-44',
		jwk: params.leafKey.jwk,
		nonce: params.nonce,
		url: params.url
	}
	const protB64 = bytesToBase64Url(utf8Encode(JSON.stringify(protectedHeader)))
	const payB64 = bytesToBase64Url(
		utf8Encode(
			JSON.stringify({
				certificate: bytesToBase64Url(params.certDer),
				reason: params.reason
			})
		)
	)
	const signingInput = utf8Encode(`${protB64}.${payB64}`)
	const sig = ml_dsa44.sign(signingInput, params.leafKey.secretKey)
	return JSON.stringify({
		protected: protB64,
		payload: payB64,
		signature: bytesToBase64Url(sig)
	})
}

export function createTrackBMtcCsr(params: { leafKey: EphemeralLeafKey; uriSan: string }): {
	csrDer: Uint8Array
	csrB64Url: string
	csrPem: string
} {
	const csrDer = buildMlDsa44CsrDer({
		publicKey: params.leafKey.publicKey,
		uriSans: [params.uriSan],
		sign: (tbs) => ml_dsa44.sign(tbs, params.leafKey.secretKey)
	})
	return {
		csrDer,
		csrB64Url: bytesToBase64Url(csrDer),
		csrPem: toPem('CERTIFICATE REQUEST', csrDer)
	}
}
