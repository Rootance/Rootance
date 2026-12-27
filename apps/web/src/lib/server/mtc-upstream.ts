import { TESTNET_ORIGIN } from '$lib/brand'
import { bytesToBase64Url, hexToBytes, utf8Encode } from '$lib/mtc/bytes'
import { parseCosignersStatus, trustAnchorBytesToDotted } from '$lib/mtc/plants'
import { MTC_OFFLINE_SNAPSHOT } from '$lib/mtc/sample-snapshot'
import type {
	MtcDirectorySummary,
	MtcSandboxOverview,
	MtcTrackOverview,
	MtcTrackSlug,
	SandboxConnectionMode
} from '$lib/mtc/types'

export interface MtcUpstreamConfig {
	upstreamOrigin: string
	publicTestnetOrigin: string
	browserAcmeEnabled: boolean
	eabKid: string | null
	eabHmacKey: string | null
	isLocal: boolean
}

function readEnv(platform: App.Platform | undefined, key: string): string | undefined {
	const fromPlatform = platform?.env?.[key]
	if (typeof fromPlatform === 'string' && fromPlatform.trim().length > 0) {
		return fromPlatform.trim()
	}
	if (typeof process !== 'undefined' && process.env?.[key]) {
		const val = process.env[key]?.trim()
		if (val) return val
	}
	return undefined
}

export function resolveMtcUpstreamConfig(platform?: App.Platform): MtcUpstreamConfig {
	const rawOrigin = readEnv(platform, 'MTC_TESTNET_ORIGIN') ?? TESTNET_ORIGIN
	const upstreamOrigin = rawOrigin.replace(/\/+$/, '')
	const publicTestnetOrigin = (
		readEnv(platform, 'PUBLIC_MTC_TESTNET_URL') ?? TESTNET_ORIGIN
	).replace(/\/+$/, '')
	const allowBrowserRaw = readEnv(platform, 'MTC_SANDBOX_ALLOW_BROWSER_ACME')
	const browserAcmeEnabled = allowBrowserRaw !== 'false' && allowBrowserRaw !== '0'
	const eabKid = readEnv(platform, 'MTC_SANDBOX_EAB_KID') ?? null
	const eabHmacKey = readEnv(platform, 'MTC_SANDBOX_EAB_HMAC_KEY') ?? null
	const isLocal = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i.test(upstreamOrigin)
	return {
		upstreamOrigin,
		publicTestnetOrigin,
		browserAcmeEnabled,
		eabKid,
		eabHmacKey,
		isLocal
	}
}

export function isValidTrack(track: string): track is MtcTrackSlug {
	return track === 'track-a' || track === 'track-b'
}

export function isValidLogNumber(logNo: string): boolean {
	if (!/^\d{1,5}$/.test(logNo)) return false
	const n = Number.parseInt(logNo, 10)
	return n >= 1 && n <= 65535
}

export function isValidSerialHex(serial: string): boolean {
	return /^[0-9a-fA-F]{16}$/.test(serial)
}

const C2SP_TILE_RE =
	/^tile\/(?:entries|[0-6])\/(?:x\d{3}\/)*\d{3}(?:\.p\/(?:[1-9]|[1-9]\d|1\d\d|2[0-4]\d|25[0-5]))?$/

export function isValidTlogSubpath(subpath: string): boolean {
	if (subpath === 'checkpoint' || subpath === 'landmarks' || subpath === 'consistency') {
		return true
	}
	return C2SP_TILE_RE.test(subpath)
}

const ACME_ALLOWED_PATTERNS: Array<{ method: string[]; re: RegExp }> = [
	{ method: ['GET'], re: /^directory$/ },
	{ method: ['HEAD', 'GET'], re: /^new-nonce$/ },
	{ method: ['POST'], re: /^new-account$/ },
	{ method: ['POST'], re: /^new-order$/ },
	{ method: ['POST'], re: /^order\/[A-Za-z0-9_-]{1,96}$/ },
	{ method: ['POST'], re: /^finalize\/[A-Za-z0-9_-]{1,96}$/ },
	{ method: ['POST'], re: /^cert\/[A-Za-z0-9_-]{1,96}$/ },
	{ method: ['GET', 'POST'], re: /^cert\/[A-Za-z0-9_-]{1,96}\/landmark$/ },
	{ method: ['POST'], re: /^revoke-cert$/ },
	{ method: ['GET'], re: /^renewal-info\/[A-Za-z0-9_.-]{1,160}$/ }
]

export function isAllowedAcmeSubpath(method: string, subpath: string): boolean {
	const m = method.toUpperCase()
	return ACME_ALLOWED_PATTERNS.some((rule) => rule.method.includes(m) && rule.re.test(subpath))
}

export async function fetchWithTimeout(
	fetchFn: typeof fetch,
	url: string,
	init: RequestInit = {},
	timeoutMs = 3500
): Promise<Response> {
	const ctrl = new AbortController()
	const timer = setTimeout(() => ctrl.abort(), timeoutMs)
	try {
		return await fetchFn(url, { ...init, signal: ctrl.signal })
	} finally {
		clearTimeout(timer)
	}
}

// Keep an explorer session on one dataset, even if the upstream comes back mid-request.
// Direct API consumers without a source preference still get the bundled fallback.
export async function fetchSandboxAsset(
	fetchFn: typeof fetch,
	url: URL,
	upstream: string,
	init?: RequestInit
): Promise<Response | null> {
	const source = url.searchParams.get('source')
	if (source === 'offline-snapshot') return null
	try {
		return await fetchWithTimeout(fetchFn, upstream, init)
	} catch {
		return source === 'upstream' ? new Response('MTC upstream unavailable', { status: 502 }) : null
	}
}

// Lightweight per-isolate sliding-window rate limiter for mutating ACME proxy calls.
const rateBuckets = new Map<string, number[]>()

export function checkMutationRateLimit(clientKey: string, limit = 40, windowMs = 60_000): boolean {
	const now = Date.now()
	const existing = rateBuckets.get(clientKey) ?? []
	const recent = existing.filter((t) => now - t < windowMs)
	if (recent.length >= limit) {
		rateBuckets.set(clientKey, recent)
		return false
	}
	recent.push(now)
	rateBuckets.set(clientKey, recent)
	if (rateBuckets.size > 512) {
		const oldest = rateBuckets.keys().next().value
		if (oldest) rateBuckets.delete(oldest)
	}
	return true
}

/**
 * Computes an RFC 8555 §7.3.4 `HS256` External Account Binding JWS using WebCrypto HMAC-SHA256.
 * Secret key remains exclusively on the server.
 */
export async function signExternalAccountBinding(params: {
	kid: string
	hmacKey: string
	jwk: Record<string, unknown>
	newAccountUrl: string
}): Promise<{ protected: string; payload: string; signature: string }> {
	const prot = bytesToBase64Url(
		utf8Encode(
			JSON.stringify({
				alg: 'HS256',
				kid: params.kid,
				url: params.newAccountUrl
			})
		)
	)
	const pay = bytesToBase64Url(utf8Encode(JSON.stringify(params.jwk)))
	const signingInput = utf8Encode(`${prot}.${pay}`)
	const keyBytes = utf8Encode(params.hmacKey)
	const keyCopy = new Uint8Array(keyBytes.byteLength)
	keyCopy.set(keyBytes)
	const cryptoKey = await globalThis.crypto.subtle.importKey(
		'raw',
		keyCopy,
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['sign']
	)
	const inputCopy = new Uint8Array(signingInput.byteLength)
	inputCopy.set(signingInput)
	const sigBuf = await globalThis.crypto.subtle.sign('HMAC', cryptoKey, inputCopy)
	return {
		protected: prot,
		payload: pay,
		signature: bytesToBase64Url(new Uint8Array(sigBuf))
	}
}

interface RawTreeHeadTrack {
	ca_id_rel_oid?: number[] | string
	log_number?: number
	tree_size?: number
	root_hash?: number[] | string
	latest_landmark?: number
}

interface RawTreeHead {
	mtc_window_id?: number
	ct_mmb_root?: number[] | string
	track_a?: RawTreeHeadTrack
	track_b?: RawTreeHeadTrack
}

function bytesFieldToHex(val: number[] | string | undefined): string {
	if (typeof val === 'string') return val
	if (Array.isArray(val)) {
		return val.map((b) => (b & 0xff).toString(16).padStart(2, '0')).join('')
	}
	return ''
}

async function fetchTrackOverview(
	fetchFn: typeof fetch,
	origin: string,
	track: MtcTrackSlug,
	headInfo: RawTreeHeadTrack | undefined
): Promise<MtcTrackOverview> {
	const [cosResp, caResp] = await Promise.all([
		fetchWithTimeout(fetchFn, `${origin}/pki/mtc/${track}/cosigners.json`, {
			headers: { Accept: 'application/json' }
		}),
		fetchWithTimeout(fetchFn, `${origin}/pki/mtc/${track}/ca.pem`, {
			headers: { Accept: 'application/x-pem-file, text/plain' }
		})
	])
	if (!cosResp.ok) {
		throw new Error(`cosigners.json HTTP ${cosResp.status}`)
	}
	if (!caResp.ok) {
		throw new Error(`ca.pem HTTP ${caResp.status}`)
	}
	const cosigners = parseCosignersStatus(await cosResp.text())
	const caPem = await caResp.text()
	const logNumber =
		cosigners.currentLogNumber || headInfo?.log_number || (track === 'track-a' ? 1 : 32769)

	const [cpResp, lmResp] = await Promise.all([
		fetchWithTimeout(fetchFn, `${origin}/mtc/${track}/${logNumber}/checkpoint`, {
			headers: { Accept: 'text/plain' }
		}).catch(() => null),
		fetchWithTimeout(fetchFn, `${origin}/mtc/${track}/${logNumber}/landmarks`, {
			headers: { Accept: 'text/plain' }
		}).catch(() => null)
	])

	const checkpointText = cpResp && cpResp.ok ? await cpResp.text() : null
	const landmarksText = lmResp && lmResp.ok ? await lmResp.text() : null

	let caIdDotted = track === 'track-a' ? '56555.1' : '56555.2'
	try {
		if (cosigners.caIdRelOidHex) {
			caIdDotted = trustAnchorBytesToDotted(hexToBytes(cosigners.caIdRelOidHex))
		}
	} catch {
		// Fall back to default PEN track ID.
	}

	const latestLandmark =
		headInfo?.latest_landmark ??
		cosigners.activeLandmarkSubtrees.reduce((acc, lm) => Math.max(acc, lm.landmarkNumber), 0)

	return {
		track,
		caIdDotted,
		logNumber,
		minActiveLogNumber: cosigners.minActiveLogNumber ?? logNumber,
		activeGenerationsCount: cosigners.activeGenerationsCount ?? 1,
		treeSize: cosigners.treeSize ?? headInfo?.tree_size ?? 0,
		rootHashHex: cosigners.rootHashHex || bytesFieldToHex(headInfo?.root_hash),
		latestLandmark,
		revokedCount: cosigners.revokedSerials.length,
		cosigners,
		caPem,
		checkpointText,
		landmarksText
	}
}

export async function loadMtcSandboxOverview(
	fetchFn: typeof fetch,
	platform?: App.Platform
): Promise<MtcSandboxOverview> {
	const cfg = resolveMtcUpstreamConfig(platform)
	const mode: SandboxConnectionMode = cfg.isLocal ? 'local' : 'live'

	try {
		const [dirResp, headResp] = await Promise.all([
			fetchWithTimeout(fetchFn, `${cfg.upstreamOrigin}/acme/directory`, {
				headers: { Accept: 'application/json' }
			}),
			fetchWithTimeout(fetchFn, `${cfg.upstreamOrigin}/pki/mtc/tree-head`, {
				headers: { Accept: 'application/json' }
			})
		])

		if (!dirResp.ok || !headResp.ok) {
			throw new Error(`Upstream returned directory=${dirResp.status}, tree-head=${headResp.status}`)
		}

		const dirJson = (await dirResp.json()) as {
			meta?: {
				chainId?: string
				caaIdentities?: string[]
				externalAccountRequired?: boolean
				supportedAccountJwsAlgs?: string[]
				supportedChallenges?: string[]
				mtcLeafSignatureSuite?: string
				mtcCosignerSignatureSuite?: string
				profiles?: Record<string, string>
			}
		}
		const headJson = (await headResp.json()) as RawTreeHead

		const [trackA, trackB] = await Promise.all([
			fetchTrackOverview(fetchFn, cfg.upstreamOrigin, 'track-a', headJson.track_a),
			fetchTrackOverview(fetchFn, cfg.upstreamOrigin, 'track-b', headJson.track_b)
		])

		const directory: MtcDirectorySummary = {
			url: `${cfg.upstreamOrigin}/acme/directory`,
			chainId: dirJson.meta?.chainId ?? null,
			caaIdentities: dirJson.meta?.caaIdentities ?? ['rootance.org'],
			externalAccountRequired: Boolean(dirJson.meta?.externalAccountRequired),
			supportedAccountJwsAlgs: dirJson.meta?.supportedAccountJwsAlgs ?? ['ML-DSA-65', 'ES256'],
			supportedChallenges: dirJson.meta?.supportedChallenges ?? ['http-01'],
			mtcLeafSignatureSuite:
				dirJson.meta?.mtcLeafSignatureSuite ??
				'FIPS-204 ML-DSA-44 (RFC 9881 OID 2.16.840.1.101.3.4.3.17)',
			mtcCosignerSignatureSuite:
				dirJson.meta?.mtcCosignerSignatureSuite ?? 'FIPS-204 ML-DSA-44 (C2SP 0x06 signed-note)',
			profiles: dirJson.meta?.profiles ?? {}
		}

		const canBrowserIssue =
			cfg.browserAcmeEnabled &&
			(!directory.externalAccountRequired || Boolean(cfg.eabKid && cfg.eabHmacKey))

		return {
			mode,
			upstreamOrigin: cfg.upstreamOrigin,
			publicTestnetOrigin: cfg.publicTestnetOrigin,
			fetchedAtUnix: Math.floor(Date.now() / 1000),
			mtcWindowId: headJson.mtc_window_id ?? 0,
			ctMmbRootHex: bytesFieldToHex(headJson.ct_mmb_root),
			browserIssuanceEnabled: canBrowserIssue,
			errorNote: null,
			directory,
			tracks: {
				'track-a': trackA,
				'track-b': trackB
			}
		}
	} catch (err) {
		const fallback = structuredClone(MTC_OFFLINE_SNAPSHOT.overview)
		fallback.mode = 'offline-snapshot'
		fallback.upstreamOrigin = cfg.upstreamOrigin
		fallback.publicTestnetOrigin = cfg.publicTestnetOrigin
		fallback.browserIssuanceEnabled = false
		fallback.errorNote = err instanceof Error ? err.message : 'Unable to reach MTC testnet upstream'
		return fallback
	}
}
