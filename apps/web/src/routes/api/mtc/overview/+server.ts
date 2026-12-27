import { loadMtcSandboxOverview } from '$lib/server/mtc-upstream'
import { json } from '@sveltejs/kit'
import type { RequestHandler } from './$types'

export const GET: RequestHandler = async ({ fetch, platform }) => {
	const overview = await loadMtcSandboxOverview(fetch, platform)
	return json(overview, {
		headers: {
			'Cache-Control': overview.mode === 'offline-snapshot' ? 'no-store' : 'public, max-age=5',
			'X-Rootance-Sandbox-Source':
				overview.mode === 'offline-snapshot' ? 'offline-snapshot' : 'upstream'
		}
	})
}
