import {
	checkMutationRateLimit,
	fetchWithTimeout,
	resolveMtcUpstreamConfig,
	signExternalAccountBinding
} from '$lib/server/mtc-upstream'
import { error, json } from '@sveltejs/kit'
import type { RequestHandler } from './$types'

export const POST: RequestHandler = async ({ request, platform, getClientAddress, fetch }) => {
	const cfg = resolveMtcUpstreamConfig(platform)
	if (!cfg.browserAcmeEnabled) {
		throw error(403, 'Browser ACME sandbox is disabled')
	}
	if (!cfg.eabKid || !cfg.eabHmacKey) {
		return json({ required: false, externalAccountBinding: null })
	}

	let clientKey: string
	try {
		clientKey = getClientAddress()
	} catch {
		clientKey = request.headers.get('cf-connecting-ip') ?? 'unknown'
	}
	if (!checkMutationRateLimit(`eab:${clientKey}`, 10, 60_000)) {
		throw error(429, 'Sandbox EAB rate limit exceeded')
	}

	const body = (await request.json().catch(() => null)) as {
		jwk?: Record<string, unknown>
		newAccountUrl?: string
	} | null
	if (!body?.jwk || typeof body.jwk !== 'object') {
		throw error(400, 'Missing account JWK')
	}
	// A gateway behind a TLS terminator advertises its public URL, which can differ
	// from the internal URL used by the sandbox proxy.
	const directory = await fetchWithTimeout(fetch, `${cfg.upstreamOrigin}/acme/directory`)
	if (!directory.ok) throw error(502, 'ACME directory unavailable')
	const { newAccount: expectedUrl } = (await directory.json()) as { newAccount?: string }
	if (!expectedUrl) throw error(502, 'ACME directory is missing newAccount')
	if (body.newAccountUrl && body.newAccountUrl !== expectedUrl) {
		throw error(400, 'Unexpected newAccountUrl')
	}

	const eab = await signExternalAccountBinding({
		kid: cfg.eabKid,
		hmacKey: cfg.eabHmacKey,
		jwk: body.jwk,
		newAccountUrl: expectedUrl
	})
	return json({ required: true, externalAccountBinding: eab })
}
