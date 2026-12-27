<script lang="ts">
	import { SITE_ORIGIN } from '$lib/brand'
	import SiteFooter from '$lib/components/layout/SiteFooter.svelte'
	import SiteHeader from '$lib/components/layout/SiteHeader.svelte'
	import CaaGenerator from '$lib/components/tools/CaaGenerator.svelte'
	import { getI18n } from '$lib/i18n'

	const i18n = getI18n()
	const m = $derived(i18n.m)
</script>

<svelte:head>
	<title>{m.meta.caaTitle}</title>
	<meta name="description" content={m.meta.caaDescription} />
	<link rel="canonical" href="{SITE_ORIGIN}/caa/" />
	<meta property="og:type" content="website" />
	<meta property="og:url" content="{SITE_ORIGIN}/caa/" />
	<meta property="og:title" content={m.meta.caaTitle} />
	<meta property="og:description" content={m.meta.caaDescription} />
	<meta property="og:image" content="{SITE_ORIGIN}/assets/og-card.png" />
	<meta name="twitter:card" content="summary_large_image" />
	<meta name="twitter:site" content="@Rootance" />
	<meta name="twitter:title" content={m.meta.caaTitle} />
	<meta name="twitter:description" content={m.meta.caaDescription} />
	<meta name="twitter:image" content="{SITE_ORIGIN}/assets/og-card.png" />
</svelte:head>

<div class="flex min-h-screen flex-col bg-basalt text-bone">
	<SiteHeader />

	<main id="main-content" tabindex="-1" class="flex-1 break-words">
		<CaaGenerator />
	</main>

	<SiteFooter />
</div>
