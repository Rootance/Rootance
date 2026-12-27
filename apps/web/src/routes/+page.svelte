<script lang="ts">
	import { SITE_ORIGIN } from '$lib/brand'
	import HeroSection from '$lib/components/home/HeroSection.svelte'
	import QuickstartSection from '$lib/components/home/QuickstartSection.svelte'
	import RoadmapSection from '$lib/components/home/RoadmapSection.svelte'
	import ScenariosSection from '$lib/components/home/ScenariosSection.svelte'
	import SecuritySection from '$lib/components/home/SecuritySection.svelte'
	import StrengthsSection from '$lib/components/home/StrengthsSection.svelte'
	import SiteFooter from '$lib/components/layout/SiteFooter.svelte'
	import SiteHeader from '$lib/components/layout/SiteHeader.svelte'
	import { getI18n } from '$lib/i18n'

	const i18n = getI18n()
	const m = $derived(i18n.m)
</script>

<svelte:head>
	<title>{m.meta.homeTitle}</title>
	<meta name="description" content={m.meta.homeDescription} />
	<link rel="canonical" href="{SITE_ORIGIN}/" />
	<meta property="og:type" content="website" />
	<meta property="og:url" content="{SITE_ORIGIN}/" />
	<meta property="og:title" content={m.meta.homeTitle} />
	<meta property="og:description" content={m.meta.homeDescription} />
	<meta property="og:image" content="{SITE_ORIGIN}/assets/og-card.png" />
	<meta name="twitter:card" content="summary_large_image" />
	<meta name="twitter:site" content="@Rootance" />
	<meta name="twitter:title" content={m.meta.homeTitle} />
	<meta name="twitter:description" content={m.meta.homeDescription} />
	<meta name="twitter:image" content="{SITE_ORIGIN}/assets/og-card.png" />
</svelte:head>

<div class="min-h-screen bg-basalt text-bone">
	<SiteHeader isHome />

	<main id="main-content" tabindex="-1" class="break-words">
		<HeroSection />
		<StrengthsSection />
		<ScenariosSection />
		<QuickstartSection />
		<SecuritySection />
		<RoadmapSection />
	</main>

	<SiteFooter isHome />
</div>
