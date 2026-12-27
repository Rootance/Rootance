import { describe, expect, it } from 'vitest'
import { POST as bindAccount } from '../../routes/api/mtc/acme/eab/+server'
import { MTC_OFFLINE_SNAPSHOT } from '$lib/mtc/sample-snapshot'
import { encodeRevocationStatusSigningPayload } from '$lib/mtc/plants'
import { fetchSandboxAsset, loadMtcSandboxOverview } from './mtc-upstream'

describe('MTC sandbox overview', () => {
	it('uses the directory newAccount URL for EAB when the gateway has a separate public URL', async () => {
		const newAccount = 'https://acme.example.org/acme/new-account'
		const event = {
			platform: {
				env: {
					MTC_TESTNET_ORIGIN: 'http://localhost:18880',
					MTC_SANDBOX_EAB_KID: 'example',
					MTC_SANDBOX_EAB_HMAC_KEY: 'local-test-only'
				}
			},
			request: new Request('http://localhost/api/mtc/acme/eab', {
				method: 'POST',
				body: JSON.stringify({ jwk: { kty: 'AKP' }, newAccountUrl: newAccount })
			}),
			getClientAddress: () => '127.0.0.1',
			fetch: async () => Response.json({ newAccount })
		}
		const response = await bindAccount(event as unknown as Parameters<typeof bindAccount>[0])
		const { externalAccountBinding } = await response.json()
		const header = JSON.parse(Buffer.from(externalAccountBinding.protected, 'base64url').toString())
		expect(header.url).toBe(newAccount)
	})

	it('keeps snapshot reads offline and reports live fetch failures without substituting a sample', async () => {
		let calls = 0
		const offline = async () => {
			calls++
			throw new Error('offline')
		}
		const url = new URL(
			'https://example.org/api/mtc/cert/track-b/8001000000000000?source=offline-snapshot'
		)
		expect(await fetchSandboxAsset(offline, url, 'https://testnet.example')).toBeNull()
		expect(calls).toBe(0)
		url.searchParams.set('source', 'upstream')
		expect((await fetchSandboxAsset(offline, url, 'https://testnet.example'))?.status).toBe(502)
		expect(calls).toBe(1)
	})

	it('preserves the exact Track B serials used in the signed Rust status through JSON transport', async () => {
		const tracks = MTC_OFFLINE_SNAPSHOT.overview.tracks
		const status = {
			...tracks['track-b'].cosigners,
			revokedSerials: ['9223653511831486465'],
			retiredSerialRanges: [
				{ startInclusive: '9223653511831486466', endInclusive: '9223653511831486467' }
			]
		}
		// rta-core emits bare u64 numbers. Quoting them here would hide rounding at the API boundary.
		const raw = JSON.stringify(status).replace(/"(\d{19})"/g, '$1')
		const overview = await loadMtcSandboxOverview(async (input) => {
			const url = String(input)
			if (url.endsWith('/acme/directory') || url.endsWith('/tree-head')) return Response.json({})
			const track = url.includes('track-a') ? tracks['track-a'] : tracks['track-b']
			if (url.endsWith('/cosigners.json')) {
				return track.track === 'track-b' ? new Response(raw) : Response.json(track.cosigners)
			}
			return new Response(track.caPem)
		})
		const roundTrip = JSON.parse(JSON.stringify(overview.tracks['track-b'].cosigners))
		expect(roundTrip.revokedSerials).toEqual(status.revokedSerials)
		expect(roundTrip.retiredSerialRanges).toEqual(status.retiredSerialRanges)
		expect(encodeRevocationStatusSigningPayload(roundTrip)).toEqual(
			encodeRevocationStatusSigningPayload(status)
		)
	})
})
