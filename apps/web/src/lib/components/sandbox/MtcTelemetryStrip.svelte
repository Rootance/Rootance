<script lang="ts">
	import { Badge, Button, Card, CopyButton, ToggleGroup } from '$lib/components/ui'
	import ArrowUpRight from '$lib/components/ui/icons/ArrowUpRight.svelte'
	import { getI18n } from '$lib/i18n'
	import type { MtcSandboxOverview, MtcTrackSlug } from '$lib/mtc/types'

	interface Props {
		overview: MtcSandboxOverview
		track: MtcTrackSlug
		refreshing: boolean
		onTrackChange: (next: MtcTrackSlug) => void
		onRefresh: () => void
	}

	let { overview, track, refreshing, onTrackChange, onRefresh }: Props = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const sb = $derived(m.sandbox)

	const activeTrack = $derived(overview.tracks[track])
	const trackItems = $derived([
		{ value: 'track-a' as const, label: sb.trackA },
		{ value: 'track-b' as const, label: sb.trackB }
	])

	const modeBadgeVariant = $derived(
		overview.mode === 'offline-snapshot' ? ('coral' as const) : ('gold' as const)
	)
	const modeLabel = $derived(
		overview.mode === 'live'
			? sb.modeLive
			: overview.mode === 'local'
				? sb.modeLocal
				: sb.modeOffline
	)

	const requiredMirrors = $derived(track === 'track-a' ? 2 : 1)
	const mirrorCount = $derived(activeTrack.cosigners.mirrorCosigners.length)
	const publicDirUrl = $derived(
		overview.mode === 'local'
			? overview.directory.url
			: `${overview.publicTestnetOrigin}/acme/directory`
	)
	const source = $derived(overview.mode === 'offline-snapshot' ? 'offline-snapshot' : 'upstream')
	const caDownloadHref = $derived(`/api/mtc/pki/${track}/ca.pem?source=${source}`)
	const cosignersHref = $derived(`/api/mtc/pki/${track}/cosigners.json?source=${source}`)
	const checkpointHref = $derived(
		`/api/mtc/tlog/${track}/${activeTrack.logNumber}/checkpoint?source=${source}`
	)
	const landmarksHref = $derived(
		`/api/mtc/tlog/${track}/${activeTrack.logNumber}/landmarks?source=${source}`
	)
</script>

<section class="border-b border-line bg-basalt-alt py-[clamp(28px,3.6vw,48px)]">
	<div class="rta-container">
		<div class="flex flex-wrap items-start justify-between gap-4">
			<div class="max-w-[74ch] min-w-0">
				<div class="mb-3 flex flex-wrap items-center gap-2.5">
					<span class="font-mono text-xs tracking-[0.06em] text-gold uppercase">
						{sb.eyebrow}
					</span>
					<Badge tone={modeBadgeVariant}>{modeLabel}</Badge>
					{#if overview.directory.chainId}
						<Badge tone="neutral">{overview.directory.chainId}</Badge>
					{/if}
				</div>
				<h1 class="text-[clamp(1.75rem,3.1vw,2.45rem)] leading-[1.18] text-bone">{sb.title}</h1>
				<p class="mt-3 text-[0.98rem] text-silver">{sb.lead}</p>
			</div>

			<div class="flex flex-wrap items-center gap-2.5">
				<ToggleGroup
					items={trackItems}
					value={track}
					onValueChange={onTrackChange}
					ariaLabel={sb.trackLabel}
				/>
				<Button variant="ghost" size="sm" onclick={onRefresh} disabled={refreshing}>
					{refreshing ? sb.refreshing : sb.refresh}
				</Button>
			</div>
		</div>

		<p
			class="mt-4 rounded-[var(--radius-rta)] border border-line bg-basalt-deep px-3.5 py-2.5 text-[0.84rem] text-silver"
		>
			<strong class="font-mono text-xs text-gold uppercase">Testnet Notice · </strong>
			{sb.caveat}
		</p>

		{#if overview.mode === 'offline-snapshot'}
			<p
				role="status"
				class="mt-3 rounded-[var(--radius-rta)] border border-coral/40 bg-coral-tint px-3.5 py-2.5 text-[0.84rem] text-bone"
			>
				{sb.offlineBanner}
			</p>
		{/if}

		<!-- Live KPI Telemetry Grid -->
		<div class="mt-5 grid grid-cols-6 gap-2.5 max-[62rem]:grid-cols-3 max-[36rem]:grid-cols-2">
			<Card class="bg-basalt-deep px-3.5 py-3">
				<p class="font-mono text-[0.72rem] text-slate uppercase">{sb.statLog}</p>
				<p class="mt-1 font-mono text-lg font-semibold text-bone">
					#{activeTrack.logNumber}
				</p>
				<p class="mt-0.5 truncate font-mono text-[0.72rem] text-silver">
					ID {activeTrack.caIdDotted}
				</p>
			</Card>

			<Card class="bg-basalt-deep px-3.5 py-3">
				<p class="font-mono text-[0.72rem] text-slate uppercase">{sb.statTreeSize}</p>
				<p class="mt-1 font-mono text-lg font-semibold text-bone">
					{activeTrack.treeSize.toLocaleString()}
				</p>
				<p class="mt-0.5 truncate font-mono text-[0.72rem] text-silver">
					{track === 'track-a' ? 'pure serverAuth' : 'agent / mTLS'}
				</p>
			</Card>

			<Card class="bg-basalt-deep px-3.5 py-3">
				<p class="font-mono text-[0.72rem] text-slate uppercase">{sb.statLandmark}</p>
				<p class="mt-1 font-mono text-lg font-semibold text-gold">
					{activeTrack.latestLandmark > 0 ? `#${activeTrack.latestLandmark}` : '—'}
				</p>
				<p class="mt-0.5 truncate font-mono text-[0.72rem] text-silver">
					{activeTrack.cosigners.activeLandmarkSubtrees.length} active
				</p>
			</Card>

			<Card class="bg-basalt-deep px-3.5 py-3">
				<p class="font-mono text-[0.72rem] text-slate uppercase">{sb.statMirrors}</p>
				<p class="mt-1 font-mono text-lg font-semibold text-bone">
					CA + {mirrorCount}/{requiredMirrors}
				</p>
				<p class="mt-0.5 truncate font-mono text-[0.72rem] text-silver">C2SP 0x06</p>
			</Card>

			<Card class="bg-basalt-deep px-3.5 py-3">
				<p class="font-mono text-[0.72rem] text-slate uppercase">{sb.statRevoked}</p>
				<p class="mt-1 font-mono text-lg font-semibold text-bone">
					{activeTrack.revokedCount}
				</p>
				<p class="mt-0.5 truncate font-mono text-[0.72rem] text-silver">O(log R) feed</p>
			</Card>

			<Card class="bg-basalt-deep px-3.5 py-3">
				<p class="font-mono text-[0.72rem] text-slate uppercase">{sb.statLeafAlg}</p>
				<p class="mt-1 font-mono text-lg font-semibold text-gold">ML-DSA-44</p>
				<p class="mt-0.5 truncate font-mono text-[0.72rem] text-silver">1,312 B PK · FIPS 204</p>
			</Card>
		</div>

		<!-- Pinned Testnet Endpoints & Trust Artifacts Strip -->
		<div
			class="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius-rta)] border border-line bg-titanium px-4 py-3"
		>
			<div class="flex min-w-0 flex-wrap items-center gap-2.5">
				<span class="font-mono text-xs text-slate">{sb.acmeDirectory}:</span>
				<code class="font-mono text-xs break-all text-gold">{publicDirUrl}</code>
				<CopyButton text={publicDirUrl} srContext={m.ui.copyCtxUrl} />
			</div>

			<div class="flex flex-wrap items-center gap-x-4 gap-y-1.5 font-mono text-xs">
				<a
					href={caDownloadHref}
					target="_blank"
					rel="noopener noreferrer"
					class="inline-flex items-center gap-1 text-silver no-underline hover:text-bone hover:underline"
				>
					<span>{sb.caPem}</span>
					<ArrowUpRight class="size-3.5 text-slate" />
				</a>
				<a
					href={cosignersHref}
					target="_blank"
					rel="noopener noreferrer"
					class="inline-flex items-center gap-1 text-silver no-underline hover:text-bone hover:underline"
				>
					<span>{sb.cosignersJson}</span>
					<ArrowUpRight class="size-3.5 text-slate" />
				</a>
				<a
					href={checkpointHref}
					target="_blank"
					rel="noopener noreferrer"
					class="inline-flex items-center gap-1 text-silver no-underline hover:text-bone hover:underline"
				>
					<span>{sb.checkpointNote}</span>
					<ArrowUpRight class="size-3.5 text-slate" />
				</a>
				<a
					href={landmarksHref}
					target="_blank"
					rel="noopener noreferrer"
					class="inline-flex items-center gap-1 text-silver no-underline hover:text-bone hover:underline"
				>
					<span>{sb.landmarksTxt}</span>
					<ArrowUpRight class="size-3.5 text-slate" />
				</a>
			</div>
		</div>
	</div>
</section>
