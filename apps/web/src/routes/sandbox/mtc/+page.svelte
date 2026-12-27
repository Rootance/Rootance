<script lang="ts">
	import { SITE_ORIGIN } from '$lib/brand'
	import SiteFooter from '$lib/components/layout/SiteFooter.svelte'
	import SiteHeader from '$lib/components/layout/SiteHeader.svelte'
	import MtcSandboxShell from '$lib/components/sandbox/MtcSandboxShell.svelte'
	import { getI18n } from '$lib/i18n'
	import type { PageData } from './$types'

	let { data }: { data: PageData } = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)
</script>

<svelte:head>
	<title>{m.meta.mtcSandboxTitle}</title>
	<meta name="description" content={m.meta.mtcSandboxDescription} />
	<link rel="canonical" href="{SITE_ORIGIN}/sandbox/mtc/" />
	<meta property="og:type" content="website" />
	<meta property="og:url" content="{SITE_ORIGIN}/sandbox/mtc/" />
	<meta property="og:title" content={m.meta.mtcSandboxTitle} />
	<meta property="og:description" content={m.meta.mtcSandboxDescription} />
	<meta property="og:image" content="{SITE_ORIGIN}/assets/og-card.png" />
	<meta name="twitter:card" content="summary_large_image" />
	<meta name="twitter:site" content="@Rootance" />
	<meta name="twitter:title" content={m.meta.mtcSandboxTitle} />
	<meta name="twitter:description" content={m.meta.mtcSandboxDescription} />
	<meta name="twitter:image" content="{SITE_ORIGIN}/assets/og-card.png" />
</svelte:head>

<div class="flex min-h-screen flex-col bg-basalt text-bone">
	<SiteHeader />

	<main id="main-content" tabindex="-1" class="flex-1 break-words">
		<MtcSandboxShell initialOverview={data.overview} />
	</main>

	<SiteFooter />
</div>
