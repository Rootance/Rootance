<script lang="ts">
	import { Badge, Button, Card, Checkbox, Disclosure, ToggleGroup } from '$lib/components/ui'
	import { getI18n } from '$lib/i18n'
	import { parseCosignersStatus } from '$lib/mtc/plants'
	import { MTC_OFFLINE_SNAPSHOT } from '$lib/mtc/sample-snapshot'
	import type {
		MtcCosignersStatus,
		MtcSandboxOverview,
		MtcTrackSlug,
		MtcVerificationReport
	} from '$lib/mtc/types'
	import { getMotion } from '$lib/motion'
	import { verifyMtcInWorker } from '$lib/mtc/worker-client'
	import { cn } from '$lib/utils'
	import { onMount, tick } from 'svelte'

	interface Props {
		overview: MtcSandboxOverview
		track: MtcTrackSlug
		incomingPem: string | null
		incomingTrack: MtcTrackSlug | null
		incomingSeq?: number
		verifySampleOnMount?: boolean
		onTrackChange: (next: MtcTrackSlug) => void
	}

	let {
		overview,
		track,
		incomingPem,
		incomingTrack,
		incomingSeq = 0,
		verifySampleOnMount = false,
		onTrackChange
	}: Props = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const vf = $derived(m.sandbox.verifier)
	const motion = getMotion()

	let certPem = $state('')
	let customCaPem = $state('')
	let customCosignersJson = $state('')
	let sampleNote = $state('')
	let trustAnchorSource = $state<'live' | 'bundled'>('live')

	let tamperExpired = $state(false)
	let tamperSan = $state(false)
	let tamperRevoked = $state(false)

	let running = $state(false)
	let report = $state<MtcVerificationReport | null>(null)
	let reportEl = $state<HTMLDivElement | null>(null)
	let parseError = $state<string | null>(null)
	const snapshotTime = MTC_OFFLINE_SNAPSHOT.overview.fetchedAtUnix + 10
	let customNowUnix = $state<number | null>(null)

	const trustAnchorItems: Array<{ value: 'live' | 'bundled'; label: string }> = [
		{ value: 'live', label: 'Live Trust Anchor' },
		{ value: 'bundled', label: 'Bundled Vector Anchor' }
	]

	// Accept certificates handed off from Explorer or Playground.
	let lastIncomingSeq = $state(0)
	$effect(() => {
		if (incomingPem && incomingSeq > 0 && incomingSeq !== lastIncomingSeq) {
			lastIncomingSeq = incomingSeq
			certPem = incomingPem
			const bundled = overview.mode === 'offline-snapshot'
			customNowUnix = bundled ? snapshotTime : null
			trustAnchorSource = bundled ? 'bundled' : 'live'
			sampleNote = bundled ? 'Bundled ML-DSA-44 vector' : 'Live certificate handed off from sandbox'
			tamperExpired = false
			tamperSan = false
			tamperRevoked = false
			const targetTrack = incomingTrack ?? track
			if (incomingTrack && incomingTrack !== track) {
				onTrackChange(incomingTrack)
			}
			void runVerify(targetTrack)
		}
	})

	async function loadSample(
		kind: 'track-a-standalone' | 'track-a-landmark' | 'track-b-standalone'
	) {
		parseError = null
		tamperExpired = false
		tamperSan = false
		tamperRevoked = false

		const targetTrack: MtcTrackSlug = kind === 'track-b-standalone' ? 'track-b' : 'track-a'
		if (track !== targetTrack) onTrackChange(targetTrack)

		// Try live upstream first when online, otherwise use bundled real ML-DSA-44 golden vector.
		const trackOverview = overview.tracks[targetTrack]
		if (overview.mode !== 'offline-snapshot' && trackOverview.treeSize > 0) {
			const serialHex = ((BigInt(trackOverview.logNumber) << 48n) | 0n)
				.toString(16)
				.padStart(16, '0')
			const qs = kind === 'track-a-landmark' ? '?landmark=1' : ''
			try {
				const resp = await fetch(`/api/mtc/cert/${targetTrack}/${serialHex}${qs}`)
				if (resp.status === 200 && resp.headers.get('X-Rootance-Sandbox-Source') === 'upstream') {
					certPem = await resp.text()
					customNowUnix = null
					trustAnchorSource = 'live'
					sampleNote = `${overview.upstreamOrigin}/pki/mtc/${targetTrack}/cert/${serialHex}${qs}`
					await runVerify(targetTrack)
					return
				}
			} catch {
				// Fall through to bundled snapshot.
			}
		}

		const samples = MTC_OFFLINE_SNAPSHOT.sampleCerts[targetTrack]
		const picked = kind === 'track-a-standalone' ? samples[samples.length - 1] : samples[0]
		if (!picked) {
			parseError = 'No sample certificate available for this track.'
			return
		}
		certPem =
			kind === 'track-a-landmark' && picked.landmarkPem ? picked.landmarkPem : picked.standalonePem
		// Anchor wall-clock time & CA/mirror trust bundle to the bundled golden snapshot.
		customNowUnix = snapshotTime
		trustAnchorSource = 'bundled'
		sampleNote = `Bundled ML-DSA-44 vector · serial 0x${picked.serialHex} (${picked.domainOrUri})`
		await runVerify(targetTrack)
	}

	// Visitors who follow "Verify a certificate" from the homepage land on the finished result.
	async function verifySampleAndReveal() {
		await loadSample('track-a-landmark')
		await tick()
		reportEl?.focus({ preventScroll: true })
		reportEl?.scrollIntoView({ behavior: motion.enabled ? 'smooth' : 'auto', block: 'start' })
	}

	onMount(() => {
		if (verifySampleOnMount && !incomingPem) void verifySampleAndReveal()
	})

	async function onFileSelected(event: Event) {
		const input = event.currentTarget as HTMLInputElement
		const file = input.files?.[0]
		if (!file) return
		certPem = await file.text()
		customNowUnix = null
		trustAnchorSource = overview.mode === 'offline-snapshot' ? 'bundled' : 'live'
		sampleNote = file.name
		await runVerify()
	}

	async function runVerify(trackOverride?: MtcTrackSlug) {
		const targetTrack = trackOverride ?? track
		if (!certPem.trim()) {
			parseError = 'Paste an MTC PEM certificate or load a sample first.'
			return
		}
		running = true
		parseError = null
		try {
			const useBundled = trustAnchorSource === 'bundled' || overview.mode === 'offline-snapshot'
			const fallbackTrackOverview = useBundled
				? MTC_OFFLINE_SNAPSHOT.overview.tracks[targetTrack]
				: overview.tracks[targetTrack]
			const caPemToUse = customCaPem.trim() || fallbackTrackOverview.caPem
			const cosignersToUse: MtcCosignersStatus = customCosignersJson.trim()
				? parseCosignersStatus(customCosignersJson)
				: fallbackTrackOverview.cosigners

			report = await verifyMtcInWorker({
				certPemOrDer: certPem,
				caPem: caPemToUse,
				cosigners: cosignersToUse,
				bundled: useBundled,
				checkpointText: fallbackTrackOverview.checkpointText,
				tamper: {
					expiredClock: tamperExpired,
					flipSanBit: tamperSan,
					simulateRevoked: tamperRevoked,
					customNowUnix
				}
			})
		} catch (err) {
			parseError = err instanceof Error ? err.message : String(err)
			report = null
		} finally {
			running = false
		}
	}

	function stepBadge(status: 'pass' | 'fail' | 'skip' | 'warn'): 'gold' | 'coral' | 'neutral' {
		if (status === 'pass') return 'gold'
		if (status === 'fail') return 'coral'
		return 'neutral'
	}
</script>

<div class="flex flex-col gap-6">
	<div>
		<h2 class="text-[1.45rem] text-bone">{vf.title}</h2>
		<p class="mt-2 max-w-[74ch] text-[0.95rem] text-silver">{vf.lead}</p>
	</div>

	<Card class="p-5">
		<div class="flex flex-wrap items-center gap-2.5">
			<Button variant="gold" size="sm" onclick={() => loadSample('track-a-landmark')}>
				{vf.loadLandmark}
			</Button>
			<Button variant="ghost" size="sm" onclick={() => loadSample('track-a-standalone')}>
				{vf.loadStandalone}
			</Button>
			<Button variant="ghost" size="sm" onclick={() => loadSample('track-b-standalone')}>
				{vf.loadTrackB}
			</Button>
			<label
				class="inline-flex h-8 cursor-pointer items-center rounded-[var(--radius-rta)] border border-line-strong bg-transparent px-3 font-mono text-xs text-silver transition-colors hover:border-silver hover:text-bone"
			>
				<span>.pem</span>
				<input type="file" accept=".pem,.crt,.cer,.txt" class="sr-only" onchange={onFileSelected} />
			</label>
		</div>

		{#if sampleNote}
			<p class="mt-2.5 font-mono text-xs text-slate">{sampleNote}</p>
		{/if}

		<div class="mt-4 flex flex-col gap-1.5">
			<label for="vf-pem" class="font-mono text-xs text-silver">{vf.certLabel}</label>
			<span id="vf-pem-hint" class="text-xs text-slate">{vf.certHint}</span>
			<textarea
				id="vf-pem"
				rows="6"
				bind:value={certPem}
				oninput={() => {
					sampleNote = ''
					customNowUnix = null
					report = null
				}}
				aria-describedby="vf-pem-hint"
				spellcheck={false}
				placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
				class="w-full rta-scrollbar rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep p-3 font-mono text-xs text-bone focus:border-gold focus:ring-0"
			></textarea>
		</div>

		<!-- Tamper Drills -->
		<div class="mt-4 rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-3.5">
			<p class="mb-2.5 font-mono text-xs text-gold uppercase">{vf.tamperTitle}</p>
			<div class="flex flex-wrap gap-x-6 gap-y-2.5">
				<Checkbox id="vf-tamper-exp" bind:checked={tamperExpired} label={vf.tamperExpired} />
				<Checkbox id="vf-tamper-san" bind:checked={tamperSan} label={vf.tamperSan} />
				<Checkbox id="vf-tamper-rev" bind:checked={tamperRevoked} label={vf.tamperRevoked} />
			</div>
		</div>

		<Disclosure summary={vf.customPinsSummary} class="mt-4">
			<div class="mt-3 grid grid-cols-2 gap-3 max-[52rem]:grid-cols-1">
				<div class="flex flex-col gap-1">
					<label for="vf-ca" class="font-mono text-xs text-silver">
						Override ca.pem (blank = pinned {track})
					</label>
					<textarea
						id="vf-ca"
						rows="4"
						bind:value={customCaPem}
						spellcheck={false}
						class="w-full rta-scrollbar rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep p-2.5 font-mono text-xs text-bone focus:border-gold focus:ring-0"
					></textarea>
				</div>
				<div class="flex flex-col gap-1">
					<label for="vf-cos" class="font-mono text-xs text-silver">
						Override cosigners.json (blank = pinned {track})
					</label>
					<textarea
						id="vf-cos"
						rows="4"
						bind:value={customCosignersJson}
						spellcheck={false}
						class="w-full rta-scrollbar rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep p-2.5 font-mono text-xs text-bone focus:border-gold focus:ring-0"
					></textarea>
				</div>
			</div>
		</Disclosure>

		<div class="mt-4 flex flex-wrap items-center justify-between gap-3">
			<Button variant="gold" size="md" onclick={() => runVerify()} disabled={running}>
				{running ? 'Verifying…' : vf.verifyBtn}
			</Button>

			{#if overview.mode !== 'offline-snapshot'}
				<ToggleGroup
					items={trustAnchorItems}
					value={trustAnchorSource}
					onValueChange={(v) => {
						trustAnchorSource = v
						if (v === 'live') customNowUnix = null
						else customNowUnix = snapshotTime
						report = null
					}}
					ariaLabel="Trust anchor source"
				/>
			{/if}
		</div>

		{#if parseError}
			<p role="alert" class="mt-3 text-sm text-coral-soft">{parseError}</p>
		{/if}
	</Card>

	{#if report}
		<div bind:this={reportEl} tabindex="-1">
			<Card class={cn('border-t-2 p-5', report.valid ? 'border-t-gold' : 'border-t-coral')}>
				<div class="flex flex-wrap items-center justify-between gap-3">
					<div class="flex flex-wrap items-center gap-2.5">
						<Badge tone={report.valid ? 'gold' : 'coral'}>
							{report.valid ? vf.resultValid : vf.resultInvalid}
						</Badge>
						{#if report.mode === 'landmark-relative'}
							<span class="font-mono text-xs text-gold">{vf.modeLandmark}</span>
						{:else if report.mode === 'standalone-cosigned'}
							<span class="font-mono text-xs text-bone">{vf.modeStandalone}</span>
						{:else if report.errorCode}
							<span class="font-mono text-xs text-coral-soft">{report.errorCode}</span>
						{/if}
					</div>
					{#if report.serialHex}
						<span class="font-mono text-xs text-slate">
							serial 0x{report.serialHex} · {report.subjectSpkiAlg ?? '—'}
						</span>
					{/if}
				</div>

				{#if report.errorMessage}
					<p role="alert" class="mt-3 text-sm text-coral-soft">{report.errorMessage}</p>
				{/if}

				<div class="mt-4 grid grid-cols-4 gap-3 max-[48rem]:grid-cols-2">
					<div class="rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-3">
						<p class="font-mono text-[0.7rem] text-slate uppercase">{vf.metricTime}</p>
						<p class="mt-1 font-mono text-base font-semibold text-gold">{report.durationMs} ms</p>
					</div>
					<div class="rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-3">
						<p class="font-mono text-[0.7rem] text-slate uppercase">{vf.metricDer}</p>
						<p class="mt-1 font-mono text-base font-semibold text-bone">
							{report.certDerBytes.toLocaleString()} B
						</p>
					</div>
					<div class="rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-3">
						<p class="font-mono text-[0.7rem] text-slate uppercase">{vf.metricProof}</p>
						<p class="mt-1 font-mono text-base font-semibold text-bone">
							{report.proofBytes.toLocaleString()} B
						</p>
					</div>
					<div class="rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-3">
						<p class="font-mono text-[0.7rem] text-slate uppercase">{vf.metricSigs}</p>
						<p class="mt-1 font-mono text-base font-semibold text-bone">
							{report.mode === 'landmark-relative'
								? '0 (Landmark fast path)'
								: report.signatureCount}
						</p>
					</div>
				</div>

				{#if report.inclusionSteps.length > 0}
					<div class="mt-5">
						<h3 class="mb-2 font-mono text-xs text-slate uppercase">{vf.inclusionPathTitle}</h3>
						<ol class="m-0 flex list-none flex-col gap-1.5 p-0 font-mono text-xs">
							{#each report.inclusionSteps as s (s.level)}
								<li
									class="flex flex-wrap items-center gap-2 rounded-[var(--radius-rta)] border border-line bg-basalt-deep px-3 py-1.5"
								>
									<span class="text-gold">L{s.level}</span>
									<span class="text-slate">[{s.side}]</span>
									<span class="break-all text-silver">{s.siblingHex}</span>
								</li>
							{/each}
						</ol>
					</div>
				{/if}

				<div class="mt-5">
					<h3 class="mb-2.5 font-mono text-xs text-slate uppercase">{vf.stepsTitle}</h3>
					<ol class="m-0 flex list-none flex-col gap-2 p-0">
						{#each report.steps as st (st.step)}
							<li
								class={cn(
									'rounded-[var(--radius-rta)] border px-3.5 py-2.5',
									st.status === 'fail'
										? 'border-coral/50 bg-coral-tint'
										: 'border-line bg-basalt-deep'
								)}
							>
								<div class="flex flex-wrap items-center justify-between gap-2">
									<span class="font-mono text-xs font-semibold text-bone">
										{String(st.step).padStart(2, '0')} · {st.summary}
									</span>
									<Badge tone={stepBadge(st.status)}>{st.status.toUpperCase()}</Badge>
								</div>
								{#if st.detail}
									<p class="mt-1 font-mono text-[0.74rem] break-all text-slate">{st.detail}</p>
								{/if}
							</li>
						{/each}
					</ol>
				</div>
			</Card>
		</div>
	{/if}
</div>
