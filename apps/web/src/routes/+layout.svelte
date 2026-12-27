<script lang="ts">
	import { browser } from '$app/environment'
	import { page } from '$app/state'
	import NavProgress from '$lib/components/layout/NavProgress.svelte'
	import { matchLocale, setI18n } from '$lib/i18n'
	import { setMotion } from '$lib/motion'
	import '../app.css'

	let { data, children } = $props()

	// Seed request-scoped i18n and motion contexts once per render tree.
	// svelte-ignore state_referenced_locally
	const i18n = setI18n(data.locale)
	const motion = setMotion()

	$effect(() => {
		const queryLang = matchLocale(page.url.searchParams.get('lang'))
		if (queryLang && queryLang !== i18n.locale) {
			i18n.set(queryLang, { animate: false, updateUrl: false })
		}
	})

	$effect(() => {
		if (!browser) return
		document.documentElement.lang = i18n.htmlLang
	})

	$effect(() => {
		if (!browser) return
		document.documentElement.dataset.motion = motion.enabled ? 'on' : 'off'
	})

	$effect(() => {
		if (!browser) return
		const query = window.matchMedia('(prefers-reduced-motion: reduce)')
		const sync = () => motion.syncSystem(query.matches)
		sync()
		query.addEventListener('change', sync)
		return () => query.removeEventListener('change', sync)
	})
</script>

<NavProgress />
{@render children()}
