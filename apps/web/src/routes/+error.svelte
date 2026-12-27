<script lang="ts">
	import { page } from '$app/state'
	import SiteFooter from '$lib/components/layout/SiteFooter.svelte'
	import SiteHeader from '$lib/components/layout/SiteHeader.svelte'
	import { Button } from '$lib/components/ui'
	import { getI18n } from '$lib/i18n'

	const i18n = getI18n()
	const m = $derived(i18n.m)

	const isNotFound = $derived(page.status === 404)
</script>

<svelte:head>
	<title>{page.status} · Rootance</title>
	<meta name="robots" content="noindex" />
</svelte:head>

<div class="flex min-h-screen flex-col bg-basalt text-bone">
	<SiteHeader />

	<main
		id="main-content"
		tabindex="-1"
		class="rta-container flex flex-1 flex-col items-center justify-center py-20 text-center"
	>
		<p class="font-mono text-sm text-gold">{page.status}</p>
		<h1 class="mt-3 text-[clamp(1.8rem,3vw,2.4rem)] text-bone">
			{isNotFound ? m.errorPage.notFoundTitle : m.errorPage.errorTitle}
		</h1>
		<p class="mt-3 max-w-[48ch] text-silver">
			{isNotFound ? m.errorPage.notFoundBody : m.errorPage.errorBody}
		</p>
		<div class="mt-7 flex flex-wrap items-center justify-center gap-3">
			<Button href="/" variant="gold" class="no-underline hover:no-underline">
				{m.errorPage.homeCta}
			</Button>
			<Button href="/caa" variant="outline" class="no-underline hover:no-underline">
				{m.errorPage.caaCta}
			</Button>
		</div>
	</main>

	<SiteFooter />
</div>
