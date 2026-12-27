import { base64ToBytes } from '$lib/mtc/bytes'
import { MTC_OFFLINE_SNAPSHOT } from '$lib/mtc/sample-snapshot'
import {
	fetchSandboxAsset,
	isValidLogNumber,
	isValidTlogSubpath,
	isValidTrack,
	resolveMtcUpstreamConfig
} from '$lib/server/mtc-upstream'
import { error } from '@sveltejs/kit'
import type { RequestHandler } from './$types'

export const GET: RequestHandler = async ({ params, url, fetch, platform }) => {
	const { track, logNo, subpath } = params
	if (!isValidTrack(track)) throw error(400, 'Invalid MTC track')
	if (!isValidLogNumber(logNo)) throw error(400, 'Invalid MTC log number')
	if (!isValidTlogSubpath(subpath)) throw error(400, 'Invalid C2SP tlog subpath')

	let query = ''
	if (subpath === 'consistency') {
		const allowedKeys = ['old', 'new', 'start', 'end']
		const qs = new URLSearchParams()
		for (const k of allowedKeys) {
			const v = url.searchParams.get(k)
			if (v !== null) {
				if (!/^\d{1,15}$/.test(v)) throw error(400, `Invalid query param ${k}`)
				qs.set(k, v)
			}
		}
		const str = qs.toString()
		if (str) query = `?${str}`
	}

	const cfg = resolveMtcUpstreamConfig(platform)
	const resp = await fetchSandboxAsset(
		fetch,
		url,
		`${cfg.upstreamOrigin}/mtc/${track}/${logNo}/${subpath}${query}`
	)
	if (resp) {
		const isFullImmutableTile = subpath.startsWith('tile/') && !subpath.includes('.p/') && resp.ok
		const headers = new Headers({
			'Content-Type': resp.headers.get('content-type') ?? 'application/octet-stream',
			'Cache-Control': isFullImmutableTile ? 'public, max-age=31536000, immutable' : 'no-store',
			'X-Rootance-Sandbox-Source': 'upstream'
		})
		return new Response(await resp.arrayBuffer(), { status: resp.status, headers })
	}

	const snapTrack = MTC_OFFLINE_SNAPSHOT.overview.tracks[track]
	if (String(snapTrack.logNumber) === logNo) {
		if (subpath === 'checkpoint' && snapTrack.checkpointText) {
			return new Response(snapTrack.checkpointText, {
				status: 200,
				headers: {
					'Content-Type': 'text/plain; charset=utf-8',
					'Cache-Control': 'no-store',
					'X-Rootance-Sandbox-Source': 'offline-snapshot'
				}
			})
		}
		if (subpath === 'landmarks' && snapTrack.landmarksText) {
			return new Response(snapTrack.landmarksText, {
				status: 200,
				headers: {
					'Content-Type': 'text/plain; charset=utf-8',
					'Cache-Control': 'no-store',
					'X-Rootance-Sandbox-Source': 'offline-snapshot'
				}
			})
		}
		const bundleKey = `${track}/${logNo}/${subpath}`
		const bundleB64 = MTC_OFFLINE_SNAPSHOT.entryBundlesBase64[bundleKey]
		if (bundleB64) {
			const bytes = base64ToBytes(bundleB64)
			const copy = new Uint8Array(bytes.byteLength)
			copy.set(bytes)
			return new Response(copy, {
				status: 200,
				headers: {
					'Content-Type': 'application/octet-stream',
					'Cache-Control': 'no-store',
					'X-Rootance-Sandbox-Source': 'offline-snapshot'
				}
			})
		}
		if (subpath === 'consistency') {
			const start = url.searchParams.get('start') ?? '0'
			const end = url.searchParams.get('end') ?? url.searchParams.get('old') ?? ''
			const oldVal = start === '0' ? end : `${start}:${end}`
			const newVal = url.searchParams.get('new') ?? ''
			if (start === '0' && end === newVal && end === String(snapTrack.treeSize)) {
				return new Response(new Uint8Array(), {
					headers: {
						'Content-Type': 'application/octet-stream',
						'Cache-Control': 'no-store',
						'X-Rootance-Sandbox-Source': 'offline-snapshot'
					}
				})
			}
			const key = `${track}/${logNo}/${oldVal}:${newVal}`
			const cp = MTC_OFFLINE_SNAPSHOT.consistencyProofsBase64[key]
			if (cp) {
				const bytes = base64ToBytes(cp.proofBase64)
				const copy = new Uint8Array(bytes.byteLength)
				copy.set(bytes)
				return new Response(copy, {
					status: 200,
					headers: {
						'Content-Type': 'application/octet-stream',
						'Cache-Control': 'no-store',
						'X-Rootance-Sandbox-Source': 'offline-snapshot'
					}
				})
			}
		}
	}

	throw error(404, 'C2SP tlog resource not found in offline snapshot')
}
