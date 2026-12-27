<script lang="ts">
	import { page } from '$app/state'
	import { getI18n } from '$lib/i18n'
	import type { MtcSandboxOverview, MtcTrackSlug } from '$lib/mtc/types'
	import { cn } from '$lib/utils'
	import { Tabs } from 'bits-ui'
	import { onMount } from 'svelte'
	import MtcExplorerTab from './MtcExplorerTab.svelte'
	import MtcPlaygroundTab from './MtcPlaygroundTab.svelte'
	import MtcRunbookTab from './MtcRunbookTab.svelte'
	import MtcTelemetryStrip from './MtcTelemetryStrip.svelte'
	import MtcVerifierTab from './MtcVerifierTab.svelte'

	const TABS = ['runbook', 'explorer', 'verifier', 'playground'] as const
	type SandboxTab = (typeof TABS)[number]

	interface Props {
		initialOverview: MtcSandboxOverview
	}

	let { initialOverview }: Props = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const sb = $derived(m.sandbox)

	// Replace the overview as a whole. Svelte proxies cannot be posted to a Worker.
	let overviewOverride = $state.raw<MtcSandboxOverview | null>(null)
	const overview = $derived(overviewOverride ?? initialOverview)
	let track = $state<MtcTrackSlug>('track-a')
	// `?tab=verifier` deep-links from the homepage and verifies a sample on arrival.
	const requestedTab = TABS.find((tab) => tab === page.url.searchParams.get('tab'))
	let activeTab = $state<SandboxTab>(requestedTab ?? 'runbook')
	let refreshing = $state(false)

	let verifierIncomingPem = $state<string | null>(null)
	let verifierIncomingTrack = $state<MtcTrackSlug | null>(null)
	let verifierIncomingSeq = $state(0)

	let tablistEl = $state<HTMLElement | null>(null)
	let moreStart = $state(false)
	let moreEnd = $state(false)

	const tabItems = $derived([
		{ value: 'runbook' as const, label: sb.tabRunbook },
		{ value: 'explorer' as const, label: sb.tabExplorer },
		{ value: 'verifier' as const, label: sb.tabVerifier },
		{ value: 'playground' as const, label: sb.tabPlayground }
	])

	async function refreshOverview() {
		refreshing = true
		try {
			const resp = await fetch('/api/mtc/overview', { cache: 'no-store' })
			if (resp.ok) {
				overviewOverride = (await resp.json()) as MtcSandboxOverview
			}
		} catch {
			// Keep existing overview on transient refresh failure.
		} finally {
			refreshing = false
		}
	}

	async function sendToVerifier(pem: string, certTrack: MtcTrackSlug) {
		// An offline lookup belongs to the bundled CA and snapshot clock even if the network recovers.
		if (overview.mode !== 'offline-snapshot') await refreshOverview()
		verifierIncomingPem = pem
		verifierIncomingTrack = certTrack
		verifierIncomingSeq += 1
		track = certTrack
		activeTab = 'verifier'
		if (typeof window !== 'undefined') {
			window.scrollTo({ top: 0, behavior: 'smooth' })
		}
	}

	function onTabChange(next: string) {
		activeTab = next as SandboxTab
		// Keep active tab scrolled cleanly into view inside horizontal tablist (`tabs` guide).
		if (tablistEl) {
			const activeBtn = tablistEl.querySelector<HTMLElement>(`[data-value="${next}"]`)
			activeBtn?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
		}
	}

	// IntersectionObserver fallback for tablist edge fades when CSS scroll-driven animations are unsupported (`tabs` guide).
	onMount(() => {
		if (!tablistEl) return
		if (typeof CSS !== 'undefined' && CSS.supports?.('animation-timeline', 'scroll()')) return
		const first = tablistEl.firstElementChild
		const last = tablistEl.lastElementChild
		if (!first || !last) return
		const observer = new IntersectionObserver(
			(entries) => {
				for (const entry of entries) {
					if (entry.target === first) moreStart = entry.intersectionRatio < 1
					if (entry.target === last) moreEnd = entry.intersectionRatio < 1
				}
			},
			{ root: tablistEl, threshold: 1, rootMargin: '1px' }
		)
		observer.observe(first)
		observer.observe(last)
		return () => observer.disconnect()
	})
</script>

<MtcTelemetryStrip
	{overview}
	{track}
	{refreshing}
	onTrackChange={(next) => (track = next)}
	onRefresh={refreshOverview}
/>

<section class="py-[clamp(24px,3.2vw,44px)]">
	<div class="rta-container">
		<Tabs.Root value={activeTab} onValueChange={onTabChange}>
			<div class="mb-7 border-b border-line">
				<Tabs.List
					bind:ref={tablistEl}
					aria-label={sb.tabsAria}
					class={cn(
						'rta-tablist-scroll -mb-px gap-1',
						moreStart && 'more-start',
						moreEnd && 'more-end'
					)}
				>
					{#each tabItems as item (item.value)}
						<Tabs.Trigger
							value={item.value}
							class={cn(
								'rta-tab-trigger inline-flex min-h-11 items-center px-4 py-2.5 font-mono text-[0.84rem] whitespace-nowrap text-silver transition-colors',
								'hover:text-bone data-[state=active]:text-gold'
							)}
						>
							{item.label}
						</Tabs.Trigger>
					{/each}
				</Tabs.List>
			</div>

			<Tabs.Content value="runbook">
				<div class="min-w-0">
					<MtcRunbookTab
						{overview}
						{track}
						onTrackChange={(next) => (track = next)}
						onOpenVerifier={() => (activeTab = 'verifier')}
					/>
				</div>
			</Tabs.Content>

			<Tabs.Content value="explorer">
				<div class="min-w-0">
					<MtcExplorerTab {overview} {track} onSendToVerifier={sendToVerifier} />
				</div>
			</Tabs.Content>

			<Tabs.Content value="verifier">
				<div class="min-w-0">
					<MtcVerifierTab
						{overview}
						{track}
						incomingPem={verifierIncomingPem}
						incomingTrack={verifierIncomingTrack}
						incomingSeq={verifierIncomingSeq}
						verifySampleOnMount={requestedTab === 'verifier'}
						onTrackChange={(next) => (track = next)}
					/>
				</div>
			</Tabs.Content>

			<Tabs.Content value="playground">
				<div class="min-w-0">
					<MtcPlaygroundTab
						{overview}
						onSendToVerifier={sendToVerifier}
						onRefreshOverview={refreshOverview}
					/>
				</div>
			</Tabs.Content>
		</Tabs.Root>
	</div>
</section>
