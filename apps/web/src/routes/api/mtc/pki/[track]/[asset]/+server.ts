import { MTC_OFFLINE_SNAPSHOT } from '$lib/mtc/sample-snapshot'
import { fetchSandboxAsset, isValidTrack, resolveMtcUpstreamConfig } from '$lib/server/mtc-upstream'
import { error } from '@sveltejs/kit'
import type { RequestHandler } from './$types'

export const GET: RequestHandler = async ({ params, url, fetch, platform }) => {
	const { track, asset } = params
	if (!isValidTrack(track)) throw error(400, 'Invalid MTC track')
	if (asset !== 'ca.pem' && asset !== 'cosigners.json') {
		throw error(404, 'Unknown MTC PKI asset')
	}

	const cfg = resolveMtcUpstreamConfig(platform)
	const resp = await fetchSandboxAsset(
		fetch,
		url,
		`${cfg.upstreamOrigin}/pki/mtc/${track}/${asset}`
	)
	if (resp?.ok) {
		const body = await resp.arrayBuffer()
		return new Response(body, {
			status: 200,
			headers: {
				'Content-Type':
					resp.headers.get('content-type') ??
					(asset === 'ca.pem' ? 'application/x-pem-file' : 'application/json'),
				'Cache-Control': asset === 'ca.pem' ? 'public, max-age=60' : 'public, max-age=5',
				'X-Rootance-Sandbox-Source': 'upstream'
			}
		})
	}
	if (resp && url.searchParams.get('source') === 'upstream')
		throw error(502, 'MTC upstream unavailable')

	const snapTrack = MTC_OFFLINE_SNAPSHOT.overview.tracks[track]
	if (asset === 'ca.pem' && snapTrack.caPem) {
		return new Response(snapTrack.caPem, {
			status: 200,
			headers: {
				'Content-Type': 'application/x-pem-file',
				'Cache-Control': 'no-store',
				'X-Rootance-Sandbox-Source': 'offline-snapshot'
			}
		})
	}
	if (asset === 'cosigners.json' && snapTrack.cosigners.caIdRelOidHex) {
		return new Response(JSON.stringify(snapTrack.cosigners, null, 2), {
			status: 200,
			headers: {
				'Content-Type': 'application/json',
				'Cache-Control': 'no-store',
				'X-Rootance-Sandbox-Source': 'offline-snapshot'
			}
		})
	}
	throw error(502, 'MTC upstream unavailable')
}
