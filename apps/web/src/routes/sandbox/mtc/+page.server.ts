import { loadMtcSandboxOverview } from '$lib/server/mtc-upstream'
import type { PageServerLoad } from './$types'

export const load: PageServerLoad = async ({ fetch, platform }) => {
	const overview = await loadMtcSandboxOverview(fetch, platform)
	return { overview }
}
