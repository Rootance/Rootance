import {
	checkMutationRateLimit,
	fetchWithTimeout,
	isAllowedAcmeSubpath,
	resolveMtcUpstreamConfig
} from '$lib/server/mtc-upstream'
import { error } from '@sveltejs/kit'
import type { RequestHandler } from './$types'

const MAX_ACME_PROXY_BODY = 128 * 1024

async function proxyAcme(
	method: 'GET' | 'HEAD' | 'POST',
	subpath: string,
	request: Request,
	fetchFn: typeof fetch,
	platform: App.Platform | undefined,
	getClientAddress: () => string
): Promise<Response> {
	const cfg = resolveMtcUpstreamConfig(platform)
	if (!cfg.browserAcmeEnabled) {
		throw error(403, 'Browser ACME sandbox proxy is disabled')
	}
	if (!isAllowedAcmeSubpath(method, subpath)) {
		throw error(404, 'ACME path not permitted by sandbox proxy')
	}

	// Revocation is a priority operation and must remain available after exhausting the order quota.
	if (method === 'POST' && subpath !== 'revoke-cert') {
		let clientKey: string
		try {
			clientKey = getClientAddress()
		} catch {
			clientKey = request.headers.get('cf-connecting-ip') ?? 'unknown'
		}
		if (!checkMutationRateLimit(`acme:${clientKey}`, 60, 60_000)) {
			throw error(429, 'Sandbox ACME rate limit exceeded — please wait a minute and retry')
		}
	}

	let bodyBuf: ArrayBuffer | undefined
	if (method === 'POST') {
		bodyBuf = await request.arrayBuffer()
		if (bodyBuf.byteLength > MAX_ACME_PROXY_BODY) {
			throw error(413, 'ACME payload exceeds sandbox limit')
		}
	}

	const forwardHeaders: Record<string, string> = {}
	const accept = request.headers.get('accept')
	if (accept) forwardHeaders.Accept = accept
	const contentType = request.headers.get('content-type')
	if (contentType && method === 'POST') forwardHeaders['Content-Type'] = contentType

	let upstream: Response
	try {
		upstream = await fetchWithTimeout(
			fetchFn,
			`${cfg.upstreamOrigin}/acme/${subpath}`,
			{
				method,
				headers: forwardHeaders,
				body: bodyBuf
			},
			15_000
		)
	} catch (err) {
		return new Response(
			JSON.stringify({
				type: 'urn:ietf:params:acme:error:serverInternal',
				detail:
					err instanceof Error
						? `Unable to reach testnet ACME gateway (${cfg.upstreamOrigin}): ${err.message}`
						: 'Unable to reach testnet ACME gateway'
			}),
			{
				status: 502,
				headers: { 'Content-Type': 'application/problem+json', 'Cache-Control': 'no-store' }
			}
		)
	}

	const outHeaders = new Headers()
	const passThrough = [
		'content-type',
		'replay-nonce',
		'location',
		'link',
		'retry-after',
		'x-mtc-landmark-number'
	]
	for (const h of passThrough) {
		const v = upstream.headers.get(h)
		if (v) outHeaders.set(h, v)
	}
	outHeaders.set('Cache-Control', 'no-store')

	if (method === 'HEAD' || upstream.status === 204 || upstream.status === 304) {
		return new Response(null, { status: upstream.status, headers: outHeaders })
	}
	return new Response(await upstream.arrayBuffer(), {
		status: upstream.status,
		headers: outHeaders
	})
}

export const GET: RequestHandler = ({ params, request, fetch, platform, getClientAddress }) =>
	proxyAcme('GET', params.subpath, request, fetch, platform, getClientAddress)

export const HEAD: RequestHandler = ({ params, request, fetch, platform, getClientAddress }) =>
	proxyAcme('HEAD', params.subpath, request, fetch, platform, getClientAddress)

export const POST: RequestHandler = ({ params, request, fetch, platform, getClientAddress }) =>
	proxyAcme('POST', params.subpath, request, fetch, platform, getClientAddress)
