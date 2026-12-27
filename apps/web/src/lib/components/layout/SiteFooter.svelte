<script lang="ts">
	import { docUrl, GITHUB_BRAND_URL, GITHUB_REPO_URL, X_URL } from '$lib/brand'
	import { getI18n } from '$lib/i18n'
	import BrandMark from './BrandMark.svelte'

	interface Props {
		isHome?: boolean
	}

	let { isHome = false }: Props = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const locale = $derived(i18n.locale)

	const linkCls =
		'block w-fit py-[5px] text-[0.88rem] text-silver no-underline transition-colors hover:text-bone hover:underline hover:underline-offset-4'
</script>

<footer class="border-t border-line py-12">
	<div
		class="rta-container grid grid-cols-[1.7fr_repeat(3,minmax(0,1fr))] gap-[26px] max-[52rem]:grid-cols-2"
	>
		<div class="max-[52rem]:col-span-full">
			<BrandMark
				href={isHome ? '#top' : '/'}
				ariaLabel={m.a11y.home}
				size={28}
				interactive={false}
			/>
			<dl class="mt-3.5 max-w-[38ch] space-y-2 text-[0.83rem] leading-[1.58]">
				<div>
					<dt class="font-mono text-[0.7rem] tracking-[0.06em] text-slate uppercase">
						{m.foot.missionLabel}
					</dt>
					<dd class="mt-0.5 text-silver">{m.foot.mission}</dd>
				</div>
				<div>
					<dt class="font-mono text-[0.7rem] tracking-[0.06em] text-slate uppercase">
						{m.foot.visionLabel}
					</dt>
					<dd class="mt-0.5 text-silver">{m.foot.vision}</dd>
				</div>
			</dl>
			<p class="mt-3.5 font-mono text-[0.78rem] text-slate">Apache-2.0 · Open Source</p>
		</div>

		<div>
			<h2 class="mb-3 text-[0.94rem] font-semibold text-bone">{m.foot.docs}</h2>
			<a href={docUrl('user-guide', locale)} class={linkCls}>{m.foot.guide}</a>
			<a href={docUrl('api-reference', locale)} class={linkCls}>{m.foot.api}</a>
			<a href={docUrl('account-id-design', locale)} class={linkCls}>{m.foot.acct}</a>
		</div>

		<div>
			<h2 class="mb-3 text-[0.94rem] font-semibold text-bone">{m.foot.project}</h2>
			<a href={GITHUB_REPO_URL} class={linkCls}>{m.foot.github}</a>
			<a href={X_URL} class={linkCls}>X (@Rootance)</a>
			<a href={docUrl('whitepaper', locale)} class={linkCls}>{m.foot.whitepaper}</a>
			<a href={docUrl('blueprint', locale)} class={linkCls}>{m.foot.blueprint}</a>
			<a href={docUrl('governance-and-roles', locale)} class={linkCls}>{m.foot.gov}</a>
		</div>

		<div>
			<h2 class="mb-3 text-[0.94rem] font-semibold text-bone">{m.foot.tools}</h2>
			<a href="/sandbox/mtc" class={linkCls}>{m.nav.sandbox}</a>
			<a href="/caa" class={linkCls}>{m.tool.caa}</a>
			<a href={docUrl('master-key-custody-explained', locale)} class={linkCls}>{m.foot.custody}</a>
			<a href={GITHUB_BRAND_URL} class={linkCls}>{m.foot.brand}</a>
		</div>
	</div>
</footer>
