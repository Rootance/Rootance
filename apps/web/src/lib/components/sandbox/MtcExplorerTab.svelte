<script lang="ts">
	import { Badge, Button, Card, Disclosure } from '$lib/components/ui'
	import { getI18n } from '$lib/i18n'
	import { parsePemBlock } from '$lib/mtc/bytes'
	import {
		decodeEntryBundle,
		formatC2spEntryBundlePath,
		formatC2spHashTilePath,
		parseC2spLandmarks
	} from '$lib/mtc/plants'
	import type {
		ConsistencyVerificationResult,
		DecodedMtcLogEntry,
		MtcSandboxOverview,
		MtcTrackSlug
	} from '$lib/mtc/types'
	import {
		verifyCheckpointInWorker,
		verifyConsistencyInWorker,
		type CheckpointVerifyResult
	} from '$lib/mtc/worker-client'
	import { cn } from '$lib/utils'
	import CodeSnippet from './CodeSnippet.svelte'

	interface Props {
		overview: MtcSandboxOverview
		track: MtcTrackSlug
		onSendToVerifier: (pem: string, track: MtcTrackSlug) => void
	}

	let { overview, track, onSendToVerifier }: Props = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const ex = $derived(m.sandbox.explorer)

	const activeTrack = $derived(overview.tracks[track])
	const source = $derived(overview.mode === 'offline-snapshot' ? 'offline-snapshot' : 'upstream')
	const landmarks = $derived(activeTrack.cosigners.activeLandmarkSubtrees)
	const parsedLandmarksDoc = $derived(
		activeTrack.landmarksText ? parseC2spLandmarks(activeTrack.landmarksText) : null
	)

	// Covered range across active landmarks on the current log generation.
	const currentGenLandmarks = $derived(
		landmarks
			.filter((lm) => lm.logNumber === activeTrack.logNumber)
			.slice()
			.sort((a, b) => a.start - b.start)
	)
	const highestLandmarkEnd = $derived(
		currentGenLandmarks.reduce((acc, lm) => Math.max(acc, lm.end), 0)
	)
	const coveredPct = $derived(
		activeTrack.treeSize > 0
			? Math.min(100, Math.round((highestLandmarkEnd / activeTrack.treeSize) * 100))
			: 0
	)

	// 1. Checkpoint signature verification
	let cpVerifying = $state(false)
	let cpResult = $state<CheckpointVerifyResult | null>(null)
	let cpError = $state<string | null>(null)

	async function runCheckpointVerify() {
		if (!activeTrack.checkpointText) return
		cpVerifying = true
		cpError = null
		try {
			cpResult = await verifyCheckpointInWorker(activeTrack.checkpointText, activeTrack.cosigners)
		} catch (err) {
			cpError = err instanceof Error ? err.message : String(err)
		} finally {
			cpVerifying = false
		}
	}

	// Reset per-track verification state when track or checkpoint changes.
	let lastTrackKey = $state('')
	$effect(() => {
		const key = `${source}:${track}:${activeTrack.logNumber}:${activeTrack.treeSize}:${activeTrack.rootHashHex}`
		if (key !== lastTrackKey) {
			lastTrackKey = key
			cpResult = null
			cpError = null
			entries = []
			entriesError = null
			certLookup = null
			certError = null
			consistencyResult = null
			consistencyError = null
		}
	})

	// 2. Append-only Consistency Proof Verifier
	let consistencyOld = $state(1)
	let consistencyNew = $state(2)
	let consistencyLoading = $state(false)
	let consistencyResult = $state<ConsistencyVerificationResult | null>(null)
	let consistencyError = $state<string | null>(null)

	$effect(() => {
		if (currentGenLandmarks.length > 0 && activeTrack.treeSize > 0) {
			const firstEnd = currentGenLandmarks[0]?.end ?? 1
			consistencyOld = Math.min(firstEnd, activeTrack.treeSize)
			consistencyNew = activeTrack.treeSize
		}
	})

	async function runConsistencyCheck() {
		consistencyLoading = true
		consistencyError = null
		consistencyResult = null
		try {
			const oldLm = currentGenLandmarks.find((lm) => lm.start === 0 && lm.end === consistencyOld)
			const oldRootHex = oldLm?.subtreeHashHex ?? null
			if (!oldRootHex) {
				throw new Error(
					`Select an active Landmark boundary starting at 0 (available: ${
						currentGenLandmarks
							.filter((l) => l.start === 0)
							.map((l) => l.end)
							.join(', ') || 'none'
					})`
				)
			}
			const newRootHex =
				consistencyNew === activeTrack.treeSize
					? activeTrack.rootHashHex
					: (currentGenLandmarks.find((lm) => lm.start === 0 && lm.end === consistencyNew)
							?.subtreeHashHex ?? null)
			if (!newRootHex || consistencyNew < consistencyOld) {
				throw new Error(
					'Choose the current tree size or a known prefix root at or after the old size.'
				)
			}
			const resp = await fetch(
				`/api/mtc/tlog/${track}/${activeTrack.logNumber}/consistency?old=${consistencyOld}&new=${consistencyNew}&source=${source}`
			)
			if (!resp.ok) {
				throw new Error(`HTTP ${resp.status}: ${await resp.text()}`)
			}
			const proofBytes = new Uint8Array(await resp.arrayBuffer())
			consistencyResult = await verifyConsistencyInWorker({
				treeSize: consistencyNew,
				start: 0,
				end: consistencyOld,
				nodeHashHex: oldRootHex,
				rootHashHex: newRootHex,
				proofBytes
			})
		} catch (err) {
			consistencyError = err instanceof Error ? err.message : String(err)
		} finally {
			consistencyLoading = false
		}
	}

	// 3. Height-8 Entry Tile Loader
	let entriesLoading = $state(false)
	let entries = $state<DecodedMtcLogEntry[]>([])
	let entriesPath = $state('')
	let entriesError = $state<string | null>(null)

	async function loadLatestEntryTile() {
		if (activeTrack.treeSize <= 0) return
		entriesLoading = true
		entriesError = null
		try {
			const lastIdx = activeTrack.treeSize - 1
			const relPath = formatC2spEntryBundlePath(lastIdx, activeTrack.treeSize)
			entriesPath = relPath
			const resp = await fetch(
				`/api/mtc/tlog/${track}/${activeTrack.logNumber}/${relPath}?source=${source}`
			)
			if (!resp.ok) {
				throw new Error(`HTTP ${resp.status}: ${await resp.text()}`)
			}
			const bytes = new Uint8Array(await resp.arrayBuffer())
			const tileStart = Math.floor(lastIdx / 256) * 256
			entries = decodeEntryBundle(bytes, activeTrack.logNumber, tileStart).reverse()
		} catch (err) {
			entriesError = err instanceof Error ? err.message : String(err)
		} finally {
			entriesLoading = false
		}
	}

	// 4. Certificate Pair Inspector (Standalone vs Landmark-Relative)
	let serialInput = $state('')
	let serialTouched = $state(false)
	let certLoading = $state(false)
	let certError = $state<string | null>(null)
	let certLookup = $state<{
		serialHex: string
		standalonePem: string
		standaloneBytes: number
		landmarkStatus: number
		landmarkPem: string | null
		landmarkBytes: number | null
		landmarkNumber: string | null
		retryAfter: string | null
		tilePath: string
		hashTilePath: string
	} | null>(null)

	const serialValid = $derived(/^[0-9a-fA-F]{16}$/.test(serialInput.trim()))
	const serialInvalid = $derived(serialTouched && !serialValid)

	$effect(() => {
		serialInput =
			activeTrack.treeSize > 0
				? (BigInt(activeTrack.logNumber) << 48n).toString(16).padStart(16, '0')
				: ''
		serialTouched = false
	})

	async function inspectSerial(targetHex?: string) {
		const raw = (targetHex ?? serialInput).trim().toLowerCase()
		if (targetHex) serialInput = raw
		serialTouched = true
		if (!/^[0-9a-f]{16}$/.test(raw)) return

		certLoading = true
		certError = null
		certLookup = null
		try {
			const [stResp, lmResp] = await Promise.all([
				fetch(`/api/mtc/cert/${track}/${raw}?source=${source}`),
				fetch(`/api/mtc/cert/${track}/${raw}?landmark=1&source=${source}`)
			])
			if (!stResp.ok) {
				throw new Error(`Standalone fetch failed: HTTP ${stResp.status} ${await stResp.text()}`)
			}
			if (!lmResp.ok) throw new Error(`Landmark fetch failed: HTTP ${lmResp.status}`)
			const standalonePem = await stResp.text()
			const standaloneBytes = parsePemBlock(standalonePem).der.length

			let landmarkPem: string | null = null
			let landmarkBytes: number | null = null
			if (lmResp.status === 200) {
				landmarkPem = await lmResp.text()
				landmarkBytes = parsePemBlock(landmarkPem).der.length
			}

			const leafIdx = Number(BigInt(`0x${raw}`) & ((1n << 48n) - 1n))
			const treeSz = Math.max(activeTrack.treeSize, leafIdx + 1)
			certLookup = {
				serialHex: raw,
				standalonePem,
				standaloneBytes,
				landmarkStatus: lmResp.status,
				landmarkPem,
				landmarkBytes,
				landmarkNumber: lmResp.headers.get('x-mtc-landmark-number'),
				retryAfter: lmResp.headers.get('retry-after'),
				tilePath: formatC2spEntryBundlePath(leafIdx, treeSz),
				hashTilePath: formatC2spHashTilePath(0, leafIdx, treeSz)
			}
		} catch (err) {
			certError = err instanceof Error ? err.message : String(err)
		} finally {
			certLoading = false
		}
	}

	function formatTs(unix: number | null): string {
		if (!unix) return '—'
		return new Date(unix * 1000).toISOString().replace('.000Z', 'Z')
	}

	function sizeSavingsPct(st: number, lm: number): string {
		if (st <= 0) return '0%'
		return `${Math.round(((st - lm) / st) * 100)}%`
	}
</script>

<div class="flex flex-col gap-6">
	<div>
		<h2 class="text-[1.45rem] text-bone">{ex.title}</h2>
		<p class="mt-2 max-w-[74ch] text-[0.95rem] text-silver">{ex.lead}</p>
	</div>

	<!-- 1. Signed-Note Checkpoint & Cosigner Verification -->
	<Card class="p-5">
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div>
				<h3 class="text-base font-semibold text-bone">{ex.checkpointTitle}</h3>
				<p class="mt-1 font-mono text-xs text-slate">
					/mtc/{track}/{activeTrack.logNumber}/checkpoint · root {activeTrack.rootHashHex.slice(
						0,
						20
					)}…
				</p>
			</div>

			<div class="flex items-center gap-2.5">
				{#if cpResult}
					<Badge tone={cpResult.quorumMet ? 'gold' : 'coral'}>
						{cpResult.quorumMet ? ex.quorumMet : ex.quorumUnmet}
					</Badge>
				{/if}
				<Button
					variant="gold"
					size="sm"
					onclick={runCheckpointVerify}
					disabled={cpVerifying || !activeTrack.checkpointText}
				>
					{cpVerifying ? ex.verifying : ex.verifyCheckpointBtn}
				</Button>
			</div>
		</div>

		{#if cpError}
			<p role="alert" class="mt-3 text-sm text-coral-soft">{cpError}</p>
		{/if}

		{#if cpResult}
			<div class="mt-4 grid grid-cols-3 gap-3 max-[52rem]:grid-cols-1">
				{#each cpResult.signatures as sig (sig.signerName + sig.keyIdHex)}
					<div
						class={cn(
							'rounded-[var(--radius-rta)] border p-3.5',
							sig.signatureValid ? 'border-gold/45 bg-basalt-deep' : 'border-coral/50 bg-coral-tint'
						)}
					>
						<div class="flex items-center justify-between gap-2">
							<span class="font-mono text-xs font-semibold text-bone">
								{sig.operatorOrg ?? sig.signerName}
							</span>
							<Badge tone={sig.signatureValid ? 'gold' : 'coral'}>
								{sig.role.toUpperCase()}
							</Badge>
						</div>
						<p class="mt-1.5 truncate font-mono text-[0.72rem] text-slate">{sig.signerName}</p>
						<dl class="mt-2.5 grid grid-cols-2 gap-1.5 font-mono text-[0.74rem]">
							<dt class="text-slate">Key ID (0x06)</dt>
							<dd class="text-right text-bone">{sig.keyIdHex}</dd>
							<dt class="text-slate">Witness Time</dt>
							<dd class="text-right text-silver">{formatTs(sig.timestampUnix)}</dd>
							<dt class="text-slate">Clock Skew</dt>
							<dd class="text-right text-silver">
								{sig.skewSecondsFromCa === null ? '—' : `${sig.skewSecondsFromCa}s`}
							</dd>
						</dl>
						<p class="mt-2 text-xs text-silver">{sig.detail}</p>
					</div>
				{/each}
			</div>
		{/if}

		{#if activeTrack.checkpointText}
			<Disclosure summary={ex.rawNote} class="mt-4">
				<div class="mt-3">
					<CodeSnippet code={activeTrack.checkpointText} label="c2sp.org/signed-note" />
				</div>
			</Disclosure>
		{/if}
	</Card>

	<!-- 2. Landmark Coverage Bar & Append-Only Consistency Proof -->
	<div class="grid grid-cols-2 gap-5 max-[56rem]:grid-cols-1">
		<Card class="p-5">
			<h3 class="text-base font-semibold text-bone">{ex.landmarkBarTitle}</h3>
			<p class="mt-1 font-mono text-xs text-slate">
				Log #{activeTrack.logNumber} · [0, {activeTrack.treeSize}) · {coveredPct}% covered
			</p>

			<div
				class="mt-4 h-7 w-full overflow-hidden rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-1"
				aria-label={ex.landmarkBarTitle}
			>
				<div class="flex h-full w-full gap-0.5">
					{#if coveredPct > 0}
						<div
							style="width: {coveredPct}%"
							class="h-full rounded-[1px] bg-gold/80 transition-[width]"
							title={ex.landmarkCovered}
						></div>
					{/if}
					{#if coveredPct < 100 && activeTrack.treeSize > 0}
						<div
							style="width: {100 - coveredPct}%"
							class="h-full rounded-[1px] bg-slate/30"
							title={ex.landmarkUncovered}
						></div>
					{/if}
				</div>
			</div>

			<div class="mt-2.5 flex flex-wrap justify-between gap-2 font-mono text-[0.74rem]">
				<span class="text-gold">■ {ex.landmarkCovered} ([0, {highestLandmarkEnd}))</span>
				<span class="text-slate">
					■ {ex.landmarkUncovered} ([{highestLandmarkEnd}, {activeTrack.treeSize}))
				</span>
			</div>

			{#if currentGenLandmarks.length === 0}
				<p class="mt-4 text-sm text-silver">{ex.noLandmarksYet}</p>
			{:else}
				<ul class="mt-4 flex list-none flex-col gap-2 p-0">
					{#each currentGenLandmarks as lm (`${lm.logNumber}-${lm.landmarkNumber}-${lm.start}-${lm.end}`)}
						<li
							class="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-rta)] border border-line bg-basalt-deep px-3 py-2 font-mono text-xs"
						>
							<span class="text-gold">Landmark #{lm.landmarkNumber}</span>
							<span class="text-bone">[{lm.start}, {lm.end})</span>
							<span class="text-slate">{lm.subtreeHashHex.slice(0, 14)}…</span>
							<span class="text-silver">exp {formatTs(lm.expiryUnix)}</span>
						</li>
					{/each}
				</ul>
			{/if}

			{#if parsedLandmarksDoc && activeTrack.landmarksText}
				<Disclosure summary="C2SP /landmarks" class="mt-3">
					<div class="mt-2.5">
						<CodeSnippet code={activeTrack.landmarksText} label="c2sp.org/mtc-tlog landmarks" />
					</div>
				</Disclosure>
			{/if}
		</Card>

		<!-- Append-Only Consistency Proof Verifier -->
		<Card class="p-5">
			<h3 class="text-base font-semibold text-bone">{ex.consistencyTitle}</h3>
			<p class="mt-1 font-mono text-xs text-slate">
				GET /mtc/{track}/{activeTrack.logNumber}/consistency?old={consistencyOld}&amp;new={consistencyNew}
			</p>

			<div class="mt-4 grid grid-cols-2 gap-3">
				<div class="flex flex-col gap-1">
					<label for="cons-old" class="font-mono text-xs text-silver">{ex.consistencyOld}</label>
					<input
						id="cons-old"
						type="number"
						min="1"
						max={Math.max(1, activeTrack.treeSize)}
						bind:value={consistencyOld}
						class="h-9 rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep px-2.5 font-mono text-sm text-bone focus:border-gold focus:ring-0"
					/>
				</div>
				<div class="flex flex-col gap-1">
					<label for="cons-new" class="font-mono text-xs text-silver">{ex.consistencyNew}</label>
					<input
						id="cons-new"
						type="number"
						min="1"
						max={Math.max(1, activeTrack.treeSize)}
						bind:value={consistencyNew}
						class="h-9 rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep px-2.5 font-mono text-sm text-bone focus:border-gold focus:ring-0"
					/>
				</div>
			</div>

			<div class="mt-3">
				<Button
					variant="gold"
					size="sm"
					onclick={runConsistencyCheck}
					disabled={consistencyLoading || currentGenLandmarks.length === 0}
				>
					{consistencyLoading ? ex.verifying : ex.consistencyBtn}
				</Button>
			</div>

			{#if consistencyError}
				<p role="alert" class="mt-3 text-sm text-coral-soft">{consistencyError}</p>
			{/if}

			{#if consistencyResult}
				<div
					class={cn(
						'mt-4 rounded-[var(--radius-rta)] border p-3.5 text-sm',
						consistencyResult.valid
							? 'border-gold/45 bg-gold-tint text-bone'
							: 'border-coral/50 bg-coral-tint text-bone'
					)}
				>
					<p class="font-medium">
						{consistencyResult.valid ? ex.consistencyOk : ex.consistencyFail}
					</p>
					<p class="mt-1 font-mono text-xs text-silver">
						{consistencyResult.proofHashCount} SHA-256 node(s) · [{consistencyResult.oldSize} →
						{consistencyResult.newSize}]
					</p>
					{#if consistencyResult.steps.length > 0}
						<ol class="mt-2.5 flex list-none flex-col gap-1 p-0 font-mono text-[0.72rem]">
							{#each consistencyResult.steps as step (step.index)}
								<li class="text-silver">
									#{step.index} [{step.op}] {step.siblingHex}
								</li>
							{/each}
						</ol>
					{/if}
				</div>
			{/if}
		</Card>
	</div>

	<!-- 3. Certificate Pair Lookup & Height-8 Tile Entries -->
	<Card class="p-5">
		<div class="flex flex-wrap items-start justify-between gap-3">
			<div>
				<h3 class="text-base font-semibold text-bone">{ex.lookupTitle}</h3>
				<p class="mt-1 text-sm text-silver">{ex.lookupHint}</p>
			</div>
			<Button
				variant="ghost"
				size="sm"
				onclick={loadLatestEntryTile}
				disabled={entriesLoading || activeTrack.treeSize === 0}
			>
				{entriesLoading ? ex.verifying : ex.loadEntriesBtn}
			</Button>
		</div>

		<form
			class="mt-4 flex flex-wrap items-end gap-3"
			onsubmit={(e) => {
				e.preventDefault()
				inspectSerial()
			}}
		>
			<div class="flex min-w-[240px] flex-1 flex-col gap-1">
				<label for="ex-serial" class="font-mono text-xs text-silver">{ex.lookupSerialLabel}</label>
				<input
					id="ex-serial"
					type="text"
					bind:value={serialInput}
					required
					pattern={'^[0-9a-fA-F]{16}$'}
					spellcheck={false}
					autocapitalize="none"
					aria-invalid={serialInvalid ? 'true' : 'false'}
					aria-describedby={serialInvalid ? 'ex-serial-err' : undefined}
					onblur={() => (serialTouched = true)}
					class={cn(
						'rta-validated-input h-10 w-full rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep px-3 font-mono text-sm text-bone focus:border-gold focus:ring-0',
						serialInvalid && 'rta-user-invalid'
					)}
				/>
				<p id="ex-serial-err" class="rta-field-error text-xs text-coral-soft">{ex.lookupError}</p>
			</div>
			<Button type="submit" variant="gold" size="md" disabled={certLoading}>
				{certLoading ? ex.verifying : ex.lookupBtn}
			</Button>
		</form>

		{#if certError}
			<p role="alert" class="mt-3 text-sm text-coral-soft">{certError}</p>
		{/if}

		{#if certLookup}
			<div class="mt-5 grid grid-cols-2 gap-4 max-[52rem]:grid-cols-1">
				<div class="rounded-[var(--radius-rta)] border border-line bg-basalt-deep p-4">
					<div class="flex items-center justify-between gap-2">
						<span class="font-mono text-xs font-semibold text-bone">{ex.standaloneLabel}</span>
						<Badge tone="neutral">{certLookup.standaloneBytes.toLocaleString()} B DER</Badge>
					</div>
					<p class="mt-2 font-mono text-xs text-slate">
						Entry tile: /mtc/{track}/{activeTrack.logNumber}/{certLookup.tilePath}
					</p>
					<p class="mt-1 font-mono text-xs text-slate">
						Hash tile: /mtc/{track}/{activeTrack.logNumber}/{certLookup.hashTilePath}
					</p>
					<div class="mt-3 flex flex-wrap gap-2">
						<Button
							variant="gold"
							size="sm"
							onclick={() => certLookup && onSendToVerifier(certLookup.standalonePem, track)}
						>
							{ex.sendToVerifier}
						</Button>
					</div>
				</div>

				<div class="rounded-[var(--radius-rta)] border border-gold/40 bg-basalt-deep p-4">
					<div class="flex items-center justify-between gap-2">
						<span class="font-mono text-xs font-semibold text-gold">{ex.landmarkLabel}</span>
						{#if certLookup.landmarkBytes !== null}
							<Badge tone="gold">
								{certLookup.landmarkBytes.toLocaleString()} B DER (−{sizeSavingsPct(
									certLookup.standaloneBytes,
									certLookup.landmarkBytes
								)})
							</Badge>
						{:else}
							<Badge tone="coral">{ex.pendingLandmark}</Badge>
						{/if}
					</div>
					{#if certLookup.landmarkPem}
						<p class="mt-2 font-mono text-xs text-silver">
							Landmark #{certLookup.landmarkNumber ?? '—'} · 0 embedded signatures
						</p>
						<div class="mt-3 flex flex-wrap gap-2">
							<Button
								variant="gold"
								size="sm"
								onclick={() =>
									certLookup?.landmarkPem && onSendToVerifier(certLookup.landmarkPem, track)}
							>
								{ex.sendToVerifier}
							</Button>
						</div>
					{:else}
						<p class="mt-2 font-mono text-xs text-silver">
							HTTP {certLookup.landmarkStatus} · Retry-After: {certLookup.retryAfter ?? '—'}s
						</p>
					{/if}
				</div>
			</div>
		{/if}

		{#if entriesError}
			<p role="alert" class="mt-4 text-sm text-coral-soft">{entriesError}</p>
		{/if}

		{#if entries.length > 0}
			<div class="mt-5">
				<div class="mb-2.5 flex items-center justify-between gap-2">
					<h4 id="ex-tile-heading" class="font-mono text-xs text-slate uppercase">
						{ex.recentEntriesTitle} · {entriesPath}
					</h4>
				</div>
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					tabindex="0"
					role="region"
					aria-labelledby="ex-tile-heading"
					class="rta-table-wrap rounded-[var(--radius-rta)] border border-line bg-basalt-deep"
				>
					<table class="text-xs">
						<thead>
							<tr class="border-b border-line font-mono text-slate uppercase">
								<th scope="col" class="border-b border-line px-3 py-2 text-left">Index</th>
								<th scope="col" class="border-b border-line px-3 py-2 text-left">Serial</th>
								<th scope="col" class="border-b border-line px-3 py-2 text-left">SANs</th>
								<th scope="col" class="border-b border-line px-3 py-2 text-left">SPKI</th>
								<th scope="col" class="border-b border-line px-3 py-2 text-left">NotAfter</th>
								<th scope="col" class="border-b border-line px-3 py-2 text-left">Action</th>
							</tr>
						</thead>
						<tbody>
							{#each entries as entry (entry.serialHex)}
								<tr class="border-b border-line last:border-b-0">
									<th scope="row" class="border-b border-line px-3 py-2 font-mono text-gold">
										#{entry.index}
									</th>
									<td
										data-label="Serial"
										class="border-b border-line px-3 py-2 font-mono text-bone"
									>
										{entry.serialHex}
									</td>
									<td
										data-label="SANs"
										class="border-b border-line px-3 py-2 font-mono text-silver"
									>
										{[...entry.sans.dns, ...entry.sans.uris, ...entry.sans.ips].join(', ') || '—'}
									</td>
									<td data-label="SPKI" class="border-b border-line px-3 py-2 font-mono text-bone">
										{entry.spkiAlgName ?? '—'}
									</td>
									<td
										data-label="NotAfter"
										class="border-b border-line px-3 py-2 font-mono text-slate"
									>
										{formatTs(entry.notAfterUnix)}
									</td>
									<td data-label="Action" class="border-b border-line px-3 py-2">
										<button
											type="button"
											onclick={() => inspectSerial(entry.serialHex)}
											class="font-mono text-xs text-gold underline-offset-4 hover:underline"
										>
											Inspect
										</button>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</div>
		{/if}
	</Card>
</div>
