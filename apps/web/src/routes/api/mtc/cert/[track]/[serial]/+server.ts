import { MTC_OFFLINE_SNAPSHOT } from '$lib/mtc/sample-snapshot'
import {
	fetchWithTimeout,
	isValidSerialHex,
	isValidTrack,
	resolveMtcUpstreamConfig
} from '$lib/server/mtc-upstream'
import { error } from '@sveltejs/kit'
import type { RequestHandler } from './$types'

export const GET: RequestHandler = async ({ params, url, request, fetch, platform }) => {
	const { track, serial } = params
	if (!isValidTrack(track)) throw error(400, 'Invalid MTC track')
	if (!isValidSerialHex(serial)) throw error(400, 'Expected 16-hex MTC serial')

	const wantLandmark =
		url.searchParams.get('landmark') === '1' || url.searchParams.get('landmark') === 'true'
	const accept = request.headers.get('accept') ?? 'application/pem-certificate-chain'
	const qs = wantLandmark ? '?landmark=1' : ''
	const cfg = resolveMtcUpstreamConfig(platform)

	try {
		const resp = await fetchWithTimeout(
			fetch,
			`${cfg.upstreamOrigin}/pki/mtc/${track}/cert/${serial.toLowerCase()}${qs}`,
			{ headers: { Accept: accept } }
		)
		const headers = new Headers()
		headers.set('Content-Type', resp.headers.get('content-type') ?? 'text/plain; charset=utf-8')
		headers.set('Cache-Control', 'no-store')
		headers.set('X-Rootance-Sandbox-Source', 'upstream')
		const retryAfter = resp.headers.get('retry-after')
		if (retryAfter) headers.set('Retry-After', retryAfter)
		const lmNo = resp.headers.get('x-mtc-landmark-number')
		if (lmNo) headers.set('X-MTC-Landmark-Number', lmNo)
		return new Response(await resp.arrayBuffer(), { status: resp.status, headers })
	} catch {
		// Fall back to offline snapshot if the serial matches a bundled sample.
	}

	const sample = MTC_OFFLINE_SNAPSHOT.sampleCerts[track].find(
		(c) => c.serialHex.toLowerCase() === serial.toLowerCase()
	)
	if (!sample) throw error(404, 'Certificate not found in offline snapshot')
	if (wantLandmark) {
		if (!sample.landmarkPem) {
			return new Response(
				JSON.stringify({
					status: 'pending_landmark',
					logNumber: sample.logNumber,
					leafIndex: sample.leafIndex,
					retryAfterSecs: 600
				}),
				{
					status: 202,
					headers: {
						'Content-Type': 'application/json',
						'Retry-After': '600',
						'Cache-Control': 'no-store',
						'X-Rootance-Sandbox-Source': 'offline-snapshot'
					}
				}
			)
		}
		const headers = new Headers({
			'Content-Type': 'application/pem-certificate-chain',
			'Cache-Control': 'no-store',
			'X-Rootance-Sandbox-Source': 'offline-snapshot'
		})
		if (sample.landmarkNumber !== null) {
			headers.set('X-MTC-Landmark-Number', String(sample.landmarkNumber))
		}
		return new Response(sample.landmarkPem, { status: 200, headers })
	}

	return new Response(sample.standalonePem, {
		status: 200,
		headers: {
			'Content-Type': 'application/pem-certificate-chain',
			'Cache-Control': 'no-store',
			'X-Rootance-Sandbox-Source': 'offline-snapshot'
		}
	})
}
