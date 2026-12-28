<script lang="ts">
	import { Badge, Button, Card, ToggleGroup } from '$lib/components/ui'
	import { getI18n } from '$lib/i18n'
	import { parsePemBlock } from '$lib/mtc/bytes'
	import type { AcmeTraceStep, MtcSandboxOverview, MtcTrackSlug } from '$lib/mtc/types'
	import {
		buildTrackBCsrInWorker,
		initEphemeralAcmeKeysInWorker,
		signAccountJwsInWorker,
		signLeafRevokeJwsInWorker
	} from '$lib/mtc/worker-client'
	import { cn } from '$lib/utils'

	interface Props {
		overview: MtcSandboxOverview
		onSendToVerifier: (pem: string, track: MtcTrackSlug) => void | Promise<void>
		onRefreshOverview: () => void | Promise<void>
	}

	let { overview, onSendToVerifier, onRefreshOverview }: Props = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const pg = $derived(m.sandbox.playground)

	type TrackBProfile = 'mtcClient' | 'mtc-track-b'

	let profile = $state<TrackBProfile>('mtc-track-b')
	let workloadLabel = $state('sandbox-agent')
	let labelTouched = $state(false)

	let running = $state(false)
	let polling = $state(false)
	let revoking = $state(false)
	let errorMsg = $state<string | null>(null)
	let traces = $state<AcmeTraceStep[]>([])

	let issuedState = $state<{
		sessionId: string
		accountId: string
		uriSan: string
		serialHex: string
		ariCertId: string | null
		certId: string
		standalonePem: string
		standaloneBytes: number
		landmarkPem: string | null
		landmarkBytes: number | null
		landmarkNumber: string | null
		revoked: boolean
		ariWindowAfterRevoke: string | null
		upstreamOrigin: string
	} | null>(null)

	const labelValid = $derived(/^[a-z0-9][a-z0-9_-]{0,39}$/.test(workloadLabel.trim()))
	const labelInvalid = $derived(labelTouched && !labelValid)

	const profileItems: Array<{ value: TrackBProfile; label: string }> = [
		{ value: 'mtc-track-b', label: 'mtc-track-b (mTLS · 90d)' },
		{ value: 'mtcClient', label: 'mtcClient (clientAuth · 90d)' }
	]

	function pushTrace(step: AcmeTraceStep) {
		traces = [...traces, step]
	}

	function upstreamPathFromUrl(fullUrl: string, baseOrigin: string): string {
		const normalized = baseOrigin.replace(/\/+$/, '')
		const prefix = `${normalized}/acme/`
		if (fullUrl.startsWith(prefix)) return fullUrl.slice(prefix.length)
		const idx = fullUrl.indexOf('/acme/')
		if (idx >= 0) return fullUrl.slice(idx + '/acme/'.length)
		throw new Error(`Unexpected ACME URL: ${fullUrl}`)
	}

	async function fetchNonce(): Promise<string> {
		const t0 = performance.now()
		const resp = await fetch('/api/mtc/acme/new-nonce', { method: 'GET', cache: 'no-store' })
		const nonce = resp.headers.get('replay-nonce')
		pushTrace({
			id: `nonce-${traces.length}`,
			step: 'Replay-Nonce',
			method: 'GET',
			path: '/acme/new-nonce',
			status: resp.status,
			durationMs: Math.round(performance.now() - t0),
			replayNonce: nonce,
			summary: nonce ? 'Issued fresh single-use Replay-Nonce' : 'Missing Replay-Nonce'
		})
		if (!resp.ok || !nonce) throw new Error(`Failed to fetch Replay-Nonce (HTTP ${resp.status})`)
		return nonce
	}

	async function runBrowserIssuance() {
		labelTouched = true
		if (!labelValid) return

		running = true
		errorMsg = null
		traces = []
		issuedState = null

		try {
			// 1. Directory discovery
			const tDir = performance.now()
			const dirResp = await fetch('/api/mtc/acme/directory')
			const dirJson = (await dirResp.json()) as {
				newAccount: string
				newOrder: string
				revokeCert: string
				renewalInfo: string
				meta?: { externalAccountRequired?: boolean }
			}
			pushTrace({
				id: 'dir',
				step: 'Directory',
				method: 'GET',
				path: '/acme/directory',
				status: dirResp.status,
				durationMs: Math.round(performance.now() - tDir),
				summary: `Discovered ACME v2 endpoints (EAB required: ${Boolean(dirJson.meta?.externalAccountRequired)})`
			})
			if (!dirResp.ok) throw new Error(`Directory error HTTP ${dirResp.status}`)
			const baseOrigin = dirJson.newAccount.replace(/\/acme\/new-account$/, '')

			// 2. Generate ephemeral ML-DSA-65 account key + ML-DSA-44 leaf key in Web Worker
			const tKey = performance.now()
			const keys = await initEphemeralAcmeKeysInWorker()
			pushTrace({
				id: 'keygen',
				step: 'Worker Keygen',
				method: 'LOCAL',
				path: 'Web Worker',
				status: 200,
				durationMs: Math.round(performance.now() - tKey),
				summary: `Generated ML-DSA-65 account (${keys.accountKeyBytes} B PK) + ML-DSA-44 leaf (${keys.leafKeyBytes} B PK)`
			})

			// 3. Optional server-side EAB when required by testnet policy
			let eabObj: Record<string, unknown> | null = null
			if (dirJson.meta?.externalAccountRequired) {
				const tEab = performance.now()
				const eabResp = await fetch('/api/mtc/acme/eab', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({
						jwk: keys.accountJwk,
						newAccountUrl: dirJson.newAccount
					})
				})
				const eabJson = (await eabResp.json()) as {
					externalAccountBinding?: Record<string, unknown> | null
				}
				pushTrace({
					id: 'eab',
					step: 'Sandbox EAB',
					method: 'POST',
					path: '/api/mtc/acme/eab',
					status: eabResp.status,
					durationMs: Math.round(performance.now() - tEab),
					summary: eabJson.externalAccountBinding
						? 'Attached server-signed HS256 sandbox EAB'
						: 'No EAB configured'
				})
				if (!eabResp.ok || !eabJson.externalAccountBinding) {
					throw new Error('Testnet requires EAB but sandbox EAB sponsor is not configured')
				}
				eabObj = eabJson.externalAccountBinding
			}

			// 4. Open ACME account
			let nonce = await fetchNonce()
			const acctPayload: Record<string, unknown> = {
				termsOfServiceAgreed: true,
				contact: ['mailto:sandbox@rootance.org']
			}
			if (eabObj) acctPayload.externalAccountBinding = eabObj
			const acctJws = await signAccountJwsInWorker({
				sessionId: keys.sessionId,
				nonce,
				url: dirJson.newAccount,
				payload: acctPayload
			})
			const tAcct = performance.now()
			const acctResp = await fetch('/api/mtc/acme/new-account', {
				method: 'POST',
				headers: { 'Content-Type': 'application/jose+json' },
				body: acctJws
			})
			const acctJson = (await acctResp.json()) as { accountId?: string; detail?: string }
			const kid = acctResp.headers.get('location')
			nonce = acctResp.headers.get('replay-nonce') ?? (await fetchNonce())
			pushTrace({
				id: 'acct',
				step: 'New Account',
				method: 'POST',
				path: '/acme/new-account',
				status: acctResp.status,
				durationMs: Math.round(performance.now() - tAcct),
				location: kid,
				replayNonce: nonce,
				summary: acctJson.accountId
					? `AccountId ${acctJson.accountId} registered (ML-DSA-65 AKP)`
					: (acctJson.detail ?? 'Account registration failed')
			})
			if (!acctResp.ok || !kid || !acctJson.accountId) {
				throw new Error(acctJson.detail ?? `new-account HTTP ${acctResp.status}`)
			}

			// 5. Create zero-challenge Track B order (`rta://<AccountId>/<label>`)
			const uriSan = `rta://${acctJson.accountId}/${workloadLabel.trim()}`
			const ordJws = await signAccountJwsInWorker({
				sessionId: keys.sessionId,
				kid,
				nonce,
				url: dirJson.newOrder,
				payload: {
					profile,
					identifiers: [{ type: 'uri', value: uriSan }]
				}
			})
			const tOrd = performance.now()
			const ordResp = await fetch('/api/mtc/acme/new-order', {
				method: 'POST',
				headers: { 'Content-Type': 'application/jose+json' },
				body: ordJws
			})
			const ordJson = (await ordResp.json()) as {
				status?: string
				finalize?: string
				detail?: string
			}
			nonce = ordResp.headers.get('replay-nonce') ?? (await fetchNonce())
			pushTrace({
				id: 'ord',
				step: 'New Order',
				method: 'POST',
				path: '/acme/new-order',
				status: ordResp.status,
				durationMs: Math.round(performance.now() - tOrd),
				location: ordResp.headers.get('location'),
				summary:
					ordJson.status === 'ready'
						? `Order immediately ready (0 challenges) for ${uriSan}`
						: (ordJson.detail ?? `Order status: ${ordJson.status}`)
			})
			if (!ordResp.ok || !ordJson.finalize) {
				throw new Error(ordJson.detail ?? `new-order HTTP ${ordResp.status}`)
			}

			// 6. Build ML-DSA-44 PKCS#10 CSR in Web Worker & Finalize
			const tCsr = performance.now()
			const csr = await buildTrackBCsrInWorker({ sessionId: keys.sessionId, uriSan })
			pushTrace({
				id: 'csr',
				step: 'Build ML-DSA-44 CSR',
				method: 'LOCAL',
				path: 'Web Worker',
				status: 200,
				durationMs: Math.round(performance.now() - tCsr),
				summary: `Signed RFC 9881 ML-DSA-44 PKCS#10 CSR (${csr.csrBytes.toLocaleString()} B DER)`
			})

			const finSubpath = upstreamPathFromUrl(ordJson.finalize, baseOrigin)
			const finJws = await signAccountJwsInWorker({
				sessionId: keys.sessionId,
				kid,
				nonce,
				url: ordJson.finalize,
				payload: { csr: csr.csrB64Url }
			})
			const tFin = performance.now()
			const finResp = await fetch(`/api/mtc/acme/${finSubpath}`, {
				method: 'POST',
				headers: { 'Content-Type': 'application/jose+json' },
				body: finJws
			})
			const finJson = (await finResp.json()) as {
				certificate?: string
				qtnSerialHex?: string
				qtnAriCertId?: string
				detail?: string
			}
			nonce = finResp.headers.get('replay-nonce') ?? (await fetchNonce())
			pushTrace({
				id: 'fin',
				step: 'Finalize Order',
				method: 'POST',
				path: `/acme/${finSubpath}`,
				status: finResp.status,
				durationMs: Math.round(performance.now() - tFin),
				summary: finJson.qtnSerialHex
					? `Settled in 1 block · serial 0x${finJson.qtnSerialHex}`
					: (finJson.detail ?? 'Finalize failed')
			})
			if (!finResp.ok || !finJson.certificate || !finJson.qtnSerialHex) {
				throw new Error(finJson.detail ?? `finalize HTTP ${finResp.status}`)
			}

			// 7. Download Standalone MTC PEM
			const certSubpath = upstreamPathFromUrl(finJson.certificate, baseOrigin)
			const certId = certSubpath.replace(/^cert\//, '')
			const certJws = await signAccountJwsInWorker({
				sessionId: keys.sessionId,
				kid,
				nonce,
				url: finJson.certificate,
				payload: null
			})
			const tCert = performance.now()
			const certResp = await fetch(`/api/mtc/acme/${certSubpath}`, {
				method: 'POST',
				headers: { 'Content-Type': 'application/jose+json' },
				body: certJws
			})
			const standalonePem = await certResp.text()
			const linkHeader = certResp.headers.get('link')
			const standaloneBytes = certResp.ok ? parsePemBlock(standalonePem).der.length : 0
			pushTrace({
				id: 'cert',
				step: 'Fetch Standalone MTC',
				method: 'POST',
				path: `/acme/${certSubpath}`,
				status: certResp.status,
				durationMs: Math.round(performance.now() - tCert),
				link: linkHeader,
				summary: certResp.ok
					? `Downloaded ML-DSA-44 Standalone MTC (${standaloneBytes.toLocaleString()} B DER)`
					: 'Certificate download failed'
			})
			if (!certResp.ok) throw new Error(`cert download HTTP ${certResp.status}`)

			issuedState = {
				sessionId: keys.sessionId,
				accountId: acctJson.accountId,
				uriSan,
				serialHex: finJson.qtnSerialHex,
				ariCertId: finJson.qtnAriCertId ?? null,
				certId,
				standalonePem,
				standaloneBytes,
				landmarkPem: null,
				landmarkBytes: null,
				landmarkNumber: null,
				revoked: false,
				ariWindowAfterRevoke: null,
				upstreamOrigin: baseOrigin
			}
			onRefreshOverview()
		} catch (err) {
			errorMsg = err instanceof Error ? err.message : String(err)
		} finally {
			running = false
		}
	}

	async function pollLandmark() {
		if (!issuedState) return
		polling = true
		errorMsg = null
		try {
			const t0 = performance.now()
			const resp = await fetch(`/api/mtc/acme/cert/${issuedState.certId}/landmark`)
			const retryAfter = resp.headers.get('retry-after')
			const lmNo = resp.headers.get('x-mtc-landmark-number')
			if (resp.status === 200) {
				const pem = await resp.text()
				const bytes = parsePemBlock(pem).der.length
				issuedState = {
					...issuedState,
					landmarkPem: pem,
					landmarkBytes: bytes,
					landmarkNumber: lmNo
				}
				pushTrace({
					id: `lm-${traces.length}`,
					step: 'Landmark Upgrade',
					method: 'GET',
					path: `/acme/cert/${issuedState.certId}/landmark`,
					status: 200,
					durationMs: Math.round(performance.now() - t0),
					landmarkNumber: lmNo,
					summary: `Upgraded to 0-signature Landmark #${lmNo ?? '?'} (${bytes.toLocaleString()} B DER)`
				})
				await onRefreshOverview()
			} else {
				const body = await resp.text()
				pushTrace({
					id: `lm-${traces.length}`,
					step: 'Landmark Poll',
					method: 'GET',
					path: `/acme/cert/${issuedState.certId}/landmark`,
					status: resp.status,
					durationMs: Math.round(performance.now() - t0),
					retryAfter,
					summary:
						resp.status === 202
							? `HTTP 202 Accepted · waiting for next Landmark (Retry-After: ${retryAfter ?? '?'}s)`
							: body
				})
			}
		} catch (err) {
			errorMsg = err instanceof Error ? err.message : String(err)
		} finally {
			polling = false
		}
	}

	async function selfRevokeWithLeafKey() {
		if (!issuedState) return
		revoking = true
		errorMsg = null
		try {
			const nonce = await fetchNonce()
			const certDer = parsePemBlock(issuedState.standalonePem).der
			const revokeUrl = `${issuedState.upstreamOrigin}/acme/revoke-cert`
			const jws = await signLeafRevokeJwsInWorker({
				sessionId: issuedState.sessionId,
				nonce,
				url: revokeUrl,
				certDer,
				reason: 1
			})
			const t0 = performance.now()
			const resp = await fetch('/api/mtc/acme/revoke-cert', {
				method: 'POST',
				headers: { 'Content-Type': 'application/jose+json' },
				body: jws
			})
			const bodyText = await resp.text()
			pushTrace({
				id: `rev-${traces.length}`,
				step: 'ML-DSA-44 Self-Revoke',
				method: 'POST',
				path: '/acme/revoke-cert',
				status: resp.status,
				durationMs: Math.round(performance.now() - t0),
				summary: resp.ok
					? 'Revoked via ML-DSA-44 certificate key JWK (reason=1 keyCompromise)'
					: bodyText
			})
			if (!resp.ok) throw new Error(bodyText || `revoke HTTP ${resp.status}`)

			// The revocation is final even if the separate ARI request fails.
			issuedState.revoked = true
			void onRefreshOverview()
			if (issuedState.ariCertId) {
				const tAri = performance.now()
				const ariResp = await fetch(`/api/mtc/acme/renewal-info/${issuedState.ariCertId}`)
				if (ariResp.ok) {
					const ariJson = (await ariResp.json()) as {
						suggestedWindow?: { start?: string; end?: string }
					}
					const ariWindow = ariJson.suggestedWindow
						? `${ariJson.suggestedWindow.start} → ${ariJson.suggestedWindow.end}`
						: null
					issuedState.ariWindowAfterRevoke = ariWindow
					pushTrace({
						id: `ari-${traces.length}`,
						step: 'RFC 9773 ARI Check',
						method: 'GET',
						path: `/acme/renewal-info/${issuedState.ariCertId}`,
						status: ariResp.status,
						durationMs: Math.round(performance.now() - tAri),
						summary: `ARI window immediately shifted: ${ariWindow ?? 'updated'}`
					})
				}
			}
		} catch (err) {
			errorMsg = err instanceof Error ? err.message : String(err)
		} finally {
			revoking = false
		}
	}

	function downloadText(filename: string, content: string) {
		const blob = new Blob([content], { type: 'application/x-pem-file' })
		const url = URL.createObjectURL(blob)
		const a = document.createElement('a')
		a.href = url
		a.download = filename
		a.click()
		URL.revokeObjectURL(url)
	}
</script>

<div class="flex flex-col gap-6">
	<div>
		<h2 class="text-xl text-bone md:text-2xl">{pg.title}</h2>
		<p class="mt-2 max-w-[74ch] text-base text-silver">{pg.lead}</p>
	</div>

	{#if !overview.browserIssuanceEnabled}
		<Card class="border-coral/40 bg-coral-tint p-5">
			<p class="text-sm text-bone">
				{overview.mode === 'offline-snapshot' ? pg.offlineNotice : pg.disabledNotice}
			</p>
		</Card>
	{/if}

	<Card class="p-5">
		<div class="grid grid-cols-[minmax(0,1fr)_auto] items-end gap-4 max-[52rem]:grid-cols-1">
			<div class="flex flex-wrap items-end gap-4">
				<div class="flex min-w-[220px] flex-1 flex-col gap-1">
					<label for="pg-label" class="font-mono text-xs text-silver">{pg.labelInput}</label>
					<span id="pg-label-hint" class="text-xs text-slate">{pg.labelHint}</span>
					<input
						id="pg-label"
						type="text"
						bind:value={workloadLabel}
						required
						pattern={'^[a-z0-9][a-z0-9_\\-]{0,39}$'}
						spellcheck={false}
						autocapitalize="none"
						aria-invalid={labelInvalid ? 'true' : 'false'}
						aria-describedby={labelInvalid ? 'pg-label-hint pg-label-err' : 'pg-label-hint'}
						onblur={() => (labelTouched = true)}
						class={cn(
							'rta-validated-input h-10 w-full rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep px-3 font-mono text-sm text-bone focus:border-gold focus:ring-0',
							labelInvalid && 'rta-user-invalid'
						)}
					/>
					<p id="pg-label-err" class="rta-field-error text-xs text-coral-soft">{pg.labelError}</p>
				</div>

				<div class="flex flex-col gap-1.5">
					<span class="font-mono text-xs text-silver">{pg.profileLabel}</span>
					<ToggleGroup
						items={profileItems}
						value={profile}
						onValueChange={(v) => (profile = v)}
						ariaLabel={pg.profileLabel}
					/>
				</div>
			</div>

			<Button
				variant="gold"
				size="md"
				onclick={runBrowserIssuance}
				disabled={running || polling || revoking || !overview.browserIssuanceEnabled}
			>
				{running ? pg.issuing : pg.issueBtn}
			</Button>
		</div>

		<p class="mt-3 font-mono text-xs text-slate">{pg.keysNote}</p>

		{#if errorMsg}
			<p role="alert" class="mt-3 text-sm text-coral-soft">{errorMsg}</p>
		{/if}
	</Card>

	{#if issuedState}
		<Card class="border-t-2 border-t-gold p-5">
			<div class="flex flex-wrap items-center justify-between gap-3">
				<div>
					<div class="flex flex-wrap items-center gap-2">
						<Badge tone={issuedState.revoked ? 'coral' : 'gold'}>
							{issuedState.revoked ? 'REVOKED' : 'ISSUED · TRACK B ML-DSA-44'}
						</Badge>
						<span class="font-mono text-xs text-silver">serial 0x{issuedState.serialHex}</span>
					</div>
					<p class="mt-1.5 font-mono text-sm break-all text-bone">{issuedState.uriSan}</p>
				</div>
				<div class="font-mono text-xs text-silver">
					Standalone: {issuedState.standaloneBytes.toLocaleString()} B
					{#if issuedState.landmarkBytes !== null}
						· Landmark #{issuedState.landmarkNumber}: {issuedState.landmarkBytes.toLocaleString()} B
					{/if}
				</div>
			</div>

			{#if issuedState.ariWindowAfterRevoke}
				<p class="mt-3 font-mono text-xs text-coral-soft">
					RFC 9773 ARI window: {issuedState.ariWindowAfterRevoke}
				</p>
			{/if}

			<div class="mt-4 flex flex-wrap gap-2.5">
				<Button
					variant="gold"
					size="sm"
					onclick={() =>
						issuedState &&
						onSendToVerifier(issuedState.landmarkPem ?? issuedState.standalonePem, 'track-b')}
				>
					{pg.openInVerifierBtn}
				</Button>
				<Button variant="ghost" size="sm" onclick={pollLandmark} disabled={polling}>
					{polling ? pg.polling : pg.pollLandmarkBtn}
				</Button>
				<Button
					variant="ghost"
					size="sm"
					onclick={() =>
						issuedState &&
						downloadText(
							`rootance-mtc-${issuedState.serialHex}.pem`,
							issuedState.landmarkPem ?? issuedState.standalonePem
						)}
				>
					{pg.downloadPem}
				</Button>
				<Button
					variant="danger"
					size="sm"
					onclick={selfRevokeWithLeafKey}
					disabled={revoking || issuedState.revoked}
				>
					{revoking ? pg.revoking : pg.revokeBtn}
				</Button>
			</div>
		</Card>
	{/if}

	{#if traces.length > 0}
		<Card class="p-5">
			<h3 id="pg-trace-heading" class="mb-3 font-mono text-xs text-slate uppercase">
				{pg.traceTitle}
			</h3>
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div
				tabindex="0"
				role="region"
				aria-labelledby="pg-trace-heading"
				class="rta-table-wrap rounded-[var(--radius-rta)] border border-line bg-basalt-deep"
			>
				<table class="text-xs">
					<thead>
						<tr class="border-b border-line font-mono text-slate uppercase">
							<th scope="col" class="border-b border-line px-3 py-2 text-left">Step</th>
							<th scope="col" class="border-b border-line px-3 py-2 text-left">Method</th>
							<th scope="col" class="border-b border-line px-3 py-2 text-left">Endpoint</th>
							<th scope="col" class="border-b border-line px-3 py-2 text-left">Status</th>
							<th scope="col" class="border-b border-line px-3 py-2 text-left">Time</th>
							<th scope="col" class="border-b border-line px-3 py-2 text-left">Detail</th>
						</tr>
					</thead>
					<tbody>
						{#each traces as t (t.id)}
							<tr class="border-b border-line last:border-b-0">
								<th scope="row" class="border-b border-line px-3 py-2 font-mono text-bone">
									{t.step}
								</th>
								<td data-label="Method" class="border-b border-line px-3 py-2 font-mono text-gold">
									{t.method}
								</td>
								<td
									data-label="Endpoint"
									class="border-b border-line px-3 py-2 font-mono text-silver"
								>
									{t.path}
								</td>
								<td data-label="Status" class="border-b border-line px-3 py-2 font-mono">
									<span class={t.status >= 400 ? 'text-coral-soft' : 'text-gold'}>
										{t.status}
									</span>
								</td>
								<td data-label="Time" class="border-b border-line px-3 py-2 font-mono text-slate">
									{t.durationMs} ms
								</td>
								<td data-label="Detail" class="border-b border-line px-3 py-2 text-silver">
									{t.summary}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</Card>
	{/if}
</div>
